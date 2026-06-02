"""
百度收录批量查询（v6 - 全局共享 kleck 架构）

关键发现：kleck 可跨 IP 使用！一个 kleck 所有 IP 都能用。

架构：
  - 全局只维护 1 个 kleck，所有 IP 的所有协程共享
  - 开跑解 1 次 kleck（不再每 IP 解一次）
  - 任一协程遇 302 → 触发全局刷新（带锁，只解 1 次，其他协程等待复用）
  - 解验证码时轮流换 IP，避免单 IP 被重点盯防
  - N 个 IP × M 协程全部并发查询，纯做出口通道

用法：
  python v6.py -i domain.txt -d 7 -o week.csv \
    --local-ips 172.21.0.5,172.21.0.10,172.21.0.12,172.21.0.13 \
    --total-concurrency 40 --delay 0.03
"""

import os
import re
import csv
import json
import time
import random
import asyncio
import aiohttp
from lxml import etree
from loguru import logger
from typing import Dict, Any, Optional, List, Set, Union

from baidu_captcha import BaiduCaptchaSolver


MOBILE_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/18.5 Mobile/15E148 Safari/604.1"
)


# ====================================================================
# 收录数解析
# ====================================================================
def _parse_count(html: str) -> int:
    patterns = [
        r'找到相关结果[约共]?\s*([\d,]+)\s*个',
        r'百度为您找到相关结果约?([\d,]+)个',
        r'<span[^>]*class="?nums_text"?[^>]*>[^<]*?约?\s*([\d,]+)\s*个',
        r'"totalNum"\s*:\s*"?(\d+)"?',
        r'"resNum"\s*:\s*"?(\d+)"?',
    ]
    for p in patterns:
        m = re.search(p, html)
        if m:
            try:
                return int(m.group(1).replace(",", ""))
            except ValueError:
                continue
    if any(kw in html for kw in ("未找到相关", "没有找到", "抱歉")):
        return 0
    try:
        dom = etree.HTML(html)
        results = dom.xpath('//*[@class="c-result result"]')
        if results:
            return len(results)
    except Exception:
        pass
    return 0


def _clean_domain(domain: str) -> str:
    d = domain.strip().lower()
    d = re.sub(r"^https?://", "", d)
    return d.split("/")[0].rstrip("/")


# ====================================================================
# 全局 kleck 管理器（核心）
# ====================================================================
class GlobalKleck:
    """
    全局共享的 kleck。所有 IP 的协程共用。
    遇 302 时由任一协程触发刷新，带锁保证只解一次。
    解验证码时轮流换 IP，分散风控压力。
    """

    def __init__(self, local_ips: List[str]):
        self.ips = local_ips or [None]
        self.kleck: Optional[str] = None
        self.version = 0
        self._lock = asyncio.Lock()
        self._solve_ip_idx = 0
        self.solve_count = 0
        self.disabled = False   # 所有渠道都解不出时为 True

    async def ensure(self, my_version: int) -> bool:
        """
        确保有可用 kleck。
        my_version: 调用者当前持有的版本号，若已被刷新则直接复用。
        返回 True=有可用 kleck，False=彻底无法获取。
        """
        if self.disabled:
            return False
        if self.kleck and self.version > my_version:
            return True

        async with self._lock:
            # 进锁后再检查一次，别的协程可能已刷新
            if self.kleck and self.version > my_version:
                return True
            if self.disabled:
                return False

            # 轮流换 IP 解验证码，最多把所有 IP 试一遍
            for _ in range(len(self.ips)):
                solve_ip = self.ips[self._solve_ip_idx % len(self.ips)]
                self._solve_ip_idx += 1
                try:
                    async with BaiduCaptchaSolver(local_ip=solve_ip) as solver:
                        result: Union[str, None, bool] = await solver.get_kleck()
                    if isinstance(result, str) and result != "RISK":
                        self.kleck = result
                        self.version += 1
                        self.solve_count += 1
                        logger.info(f"全局 kleck 刷新成功（{solve_ip or '直连'}，"
                                    f"累计 {self.solve_count} 次，版本 v{self.version}）")
                        return True
                    elif result is None:
                        # 该渠道不需要验证码，直接无 kleck 直查
                        self.kleck = None
                        self.version += 1
                        logger.info(f"{solve_ip or '直连'} 无需验证码，全局走直查")
                        return True
                    elif result == "RISK":
                        logger.warning(f"{solve_ip or '直连'} 被风控，换下一个 IP 解…")
                    else:
                        logger.warning(f"{solve_ip or '直连'} 解验证码失败，换下一个 IP…")
                except Exception as e:
                    logger.warning(f"{solve_ip or '直连'} 解验证码异常: {e}")

            logger.error("所有 IP 均无法解出 kleck，暂停 5 秒后允许重试")
            await asyncio.sleep(5)
            # 不永久 disable，给后续机会（除非外部判定）
            return self.kleck is not None or self.version > 0


# ====================================================================
# 查询执行器（共享一个 session-per-IP + 全局 kleck）
# ====================================================================
class QueryEngine:
    def __init__(self, local_ips: List[str], total_concurrency: int = 40,
                 delay: float = 0.03):
        self.ips = local_ips or [None]
        self.total_concurrency = total_concurrency
        self.delay = delay
        self.gk = GlobalKleck(self.ips)

        # 每个 IP 一个 session（连接池），查询时轮询分配
        self._sessions: Dict[str, aiohttp.ClientSession] = {}
        self._ip_rr = 0
        self._ip_lock = asyncio.Lock()

        self.request_count = 0
        self.queue: asyncio.Queue = asyncio.Queue()
        self._requeue: Dict[str, int] = {}
        self._max_requeue = 2

    def _session_for(self, ip: Optional[str]) -> aiohttp.ClientSession:
        key = ip or "_direct_"
        s = self._sessions.get(key)
        if s is None or s.closed:
            per_ip = max(4, self.total_concurrency // len(self.ips) + 2)
            connector = aiohttp.TCPConnector(
                local_addr=(ip, 0) if ip else None,
                limit=per_ip, limit_per_host=per_ip,
                keepalive_timeout=30, enable_cleanup_closed=True, ssl=False,
            )
            s = aiohttp.ClientSession(connector=connector)
            self._sessions[key] = s
        return s

    async def _next_ip(self) -> Optional[str]:
        async with self._ip_lock:
            ip = self.ips[self._ip_rr % len(self.ips)]
            self._ip_rr += 1
            return ip

    async def close(self):
        for s in self._sessions.values():
            if not s.closed:
                await s.close()

    async def query(self, domain: str, days: int) -> Dict[str, Any]:
        ip = await self._next_ip()
        session = self._session_for(ip)
        q = f"site:{domain}"
        end_ts = int(time.time())
        start_ts = end_ts - days * 86400
        gpc = f"stf={start_ts},{end_ts}|stftype=1" if days > 0 else None

        params = {"word": q, "ie": "utf-8", "from": "844b", "bd_page_type": "1"}
        if gpc:
            params["gpc"] = gpc
        headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Referer": "https://m.baidu.com/",
            "User-Agent": MOBILE_UA,
        }

        for retry in range(3):
            cur_ver = self.gk.version
            if self.gk.kleck:
                headers["Cookie"] = f"kleck={self.gk.kleck}"
            else:
                headers.pop("Cookie", None)
            try:
                async with session.get(
                    "https://m.baidu.com/s", params=params,
                    headers=headers, allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as r:
                    if r.status == 302:
                        ok = await self.gk.ensure(cur_ver)
                        if not ok:
                            return {"success": False, "domain": domain, "count": 0,
                                    "error": "kleck 不可用", "retry": True}
                        continue
                    if r.status != 200:
                        raise RuntimeError(f"HTTP {r.status}")
                    html = await r.text()
                    if "wappass.baidu.com" in html and "tuxing" in html:
                        ok = await self.gk.ensure(cur_ver)
                        if not ok:
                            return {"success": False, "domain": domain, "count": 0,
                                    "error": "kleck 不可用", "retry": True}
                        continue
                    self.request_count += 1
                    return {"success": True, "domain": domain, "days": days,
                            "count": _parse_count(html)}
            except asyncio.TimeoutError:
                if retry < 2:
                    await asyncio.sleep(0.4)
                    continue
                return {"success": False, "domain": domain, "count": 0,
                        "error": f"[{ip}] 超时", "retry": True}
            except Exception as e:
                if retry < 2:
                    await asyncio.sleep(0.4)
                    continue
                return {"success": False, "domain": domain, "count": 0,
                        "error": f"[{ip}] {str(e)[:50]}", "retry": True}
        return {"success": False, "domain": domain, "count": 0,
                "error": "3 次重试失败", "retry": True}

    async def _worker(self, on_result, days: int):
        while True:
            try:
                domain = self.queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            result = await self.query(domain, days)
            if not result.get("success") and result.get("retry"):
                cnt = self._requeue.get(domain, 0)
                if cnt < self._max_requeue:
                    self._requeue[domain] = cnt + 1
                    await self.queue.put(domain)
                    self.queue.task_done()
                    continue
            await on_result(result)
            self.queue.task_done()
            if self.delay > 0:
                await asyncio.sleep(self.delay)

    async def run(self, domains: List[str], days: int, on_result):
        for d in domains:
            self.queue.put_nowait(d)

        # 预热：全局只解 1 个 kleck
        logger.info("预热：解全局 kleck（只需 1 个，所有 IP 共享）…")
        await self.gk.ensure(-1)
        if not self.gk.kleck and self.gk.version == 0:
            logger.error("无法获取 kleck，退出")
            return
        logger.info(f"开始并发查询，共 {self.total_concurrency} 协程")

        tasks = [asyncio.create_task(self._worker(on_result, days))
                 for _ in range(self.total_concurrency)]
        await asyncio.gather(*tasks, return_exceptions=True)


# ====================================================================
# 进度持久化
# ====================================================================
def load_progress(path: str) -> Set[str]:
    if os.path.exists(path):
        try:
            return set(json.load(open(path, encoding="utf-8")))
        except Exception:
            pass
    return set()


def save_progress(path: str, done: Set[str]):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(sorted(done), f, ensure_ascii=False)
    os.replace(tmp, path)


# ====================================================================
# 批量入口
# ====================================================================
async def batch_check(domain_file, output_file, progress_file, days,
                      total_concurrency, delay, local_ips):
    with open(domain_file, encoding="utf-8") as f:
        all_domains = [_clean_domain(l) for l in f
                       if l.strip() and not l.strip().startswith("#")]
    all_domains = [d for d in all_domains if d]

    done = load_progress(progress_file)
    todo = [d for d in all_domains if d not in done]
    n_ip = len(local_ips) if local_ips else 1

    print(f"共 {len(all_domains)} 域名，已完成 {len(done)}，剩余 {len(todo)}")
    print(f"模式: 全局共享 kleck，{n_ip} IP，总并发 {total_concurrency}")
    if not todo:
        print("全部已完成")
        return

    is_new = not os.path.exists(output_file)
    csvfile = open(output_file, "a", newline="", encoding="utf-8-sig")
    writer = csv.writer(csvfile)
    if is_new:
        writer.writerow(["domain", "count", "success", "error", "timestamp"])

    write_lock = asyncio.Lock()
    counter = {"n": 0}
    t0 = time.time()
    engine = QueryEngine(local_ips, total_concurrency, delay)

    async def on_result(result):
        async with write_lock:
            counter["n"] += 1
            n = counter["n"]
            ok = result.get("success", False)
            cnt = result.get("count", 0)
            err = result.get("error", "")
            dom = result.get("domain", "")
            status = f"✓ {cnt}" if ok else f"✗ {err}"
            rate = n / (time.time() - t0)
            print(f"[{n}/{len(todo)}] {dom}  {status}   ({rate:.1f}/s)")
            writer.writerow([dom, cnt, ok, err,
                             time.strftime("%Y-%m-%d %H:%M:%S")])
            csvfile.flush()
            if ok:
                done.add(dom)
                if n % 20 == 0:
                    save_progress(progress_file, done)

    try:
        await engine.run(todo, days, on_result)
    finally:
        await engine.close()
        save_progress(progress_file, done)

    csvfile.close()
    elapsed = time.time() - t0
    print(f"\n完成，耗时 {elapsed:.1f}s，平均 {counter['n']/max(elapsed,0.1):.1f} 域名/秒")
    print(f"全局解验证码次数: {engine.gk.solve_count}")
    print(f"结果已写入 {output_file}")


# ====================================================================
# CLI
# ====================================================================
def main():
    import argparse
    parser = argparse.ArgumentParser(description="百度收录批量查询（v6 全局共享 kleck）")
    parser.add_argument("-i", "--input", default="domain.txt")
    parser.add_argument("-o", "--output", default="results.csv")
    parser.add_argument("-d", "--days", type=int, default=1)
    parser.add_argument("--local-ips", help="本机公网 IP 列表，逗号分隔")
    parser.add_argument("--total-concurrency", type=int, default=40,
                        help="总并发协程数（默认 40）")
    parser.add_argument("--delay", type=float, default=0.03)
    parser.add_argument("--reset", action="store_true")
    args = parser.parse_args()

    if args.reset and os.path.exists("progress.json"):
        os.remove("progress.json")
        print("已清空进度")

    local_ips = args.local_ips.split(",") if args.local_ips else None
    try:
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    except Exception:
        pass

    asyncio.run(batch_check(
        domain_file=args.input, output_file=args.output,
        progress_file="progress.json", days=args.days,
        total_concurrency=args.total_concurrency, delay=args.delay,
        local_ips=local_ips,
    ))


if __name__ == "__main__":
    main()
