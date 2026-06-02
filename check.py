"""
百度禁词批量检测（基于 v6 全局共享 kleck 架构）

判定信号：
  强信号：搜索结果页含"根据相关法律法规和政策...未予显示"或明确无结果
  弱信号：new_srcid 数量不足、source 结构块偏少
  判定规则见 _analyze_html()，确认抓样结果后可按需调整。

用法：
  python forbidden_check.py -i keyword.txt -o result.csv \
    --local-ips 172.21.0.5,172.21.0.10,172.21.0.12,172.21.0.13 \
    --total-concurrency 40 --delay 0.03

输出：
  result.csv      词,判定,原因,各信号计数,timestamp
  forbidden.txt   仅含被判定为异常的词（每行一个，方便直接导入网站黑名单）
"""

import os
import re
import csv
import json
import time
import asyncio
import aiohttp
from dataclasses import dataclass
from html import unescape as html_unescape
from loguru import logger
from typing import Dict, Any, Optional, List, Set, Union

from baidu_captcha import BaiduCaptchaSolver


MOBILE_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/18.5 Mobile/15E148 Safari/604.1"
)


# ====================================================================
# 判定逻辑（强信号直接判，弱信号组合判，单弱信号待复核）
# ====================================================================
@dataclass(frozen=True)
class JudgeResult:
    forbidden: bool
    review: bool
    verdict: str
    reason: str
    policy_hidden: bool
    no_result: bool
    source_n: int
    srcid_total: int
    score: int


POLICY_PATTERNS = (
    "根据相关法律法规和政策",
    "部分搜索结果未予显示",
    "搜索结果未予显示",
)

NO_RESULT_PATTERNS = (
    "抱歉，未找到相关结果",
    "没有找到相关结果",
    "未找到相关结果",
    "抱歉，没有找到",
)

SRCID_LOW_SCORE = 20
SOURCE_LOW_SCORE = 15
WEAK_SIGNAL_SCORE = SRCID_LOW_SCORE + SOURCE_LOW_SCORE


def _contains_policy_hidden(text: str) -> bool:
    return (
        any(p in text for p in POLICY_PATTERNS)
        or ("相关法律法规" in text and "未予显示" in text)
    )


def _normalize_html(raw_html: str) -> str:
    text = html_unescape(raw_html)
    return (
        text.replace('\\"', '"')
            .replace("\\'", "'")
            .replace("\\u003c", "<")
            .replace("\\u003e", ">")
    )


def _count_srcid(text: str) -> int:
    ids = re.findall(r'new_srcid["\':=\s]+["\']?(\d+)', text)
    return len(set(ids))


def _count_source_blocks(text: str) -> int:
    keyed = re.findall(r'["\']source["\']\s*:', text)
    if keyed:
        return len(keyed)
    return len(re.findall(r'"source"', text))


def _analyze_html(raw_html: str) -> JudgeResult:
    """
    判定是否"异常词"。

    强信号：
      - policy_hidden：法律法规/未予显示，基本可直接判异常
      - no_result：明确无结果，仍按异常处理

    弱信号：
      - srcid_total < 11
      - source_n < SOURCE_THRESHOLD

    过去的逻辑是任一弱信号命中就判异常，容易把低结果量或页面结构变化误判。
    现在弱信号需要叠加命中；单个弱信号只标记待复核。
    """
    text = _normalize_html(raw_html)
    policy_hidden = _contains_policy_hidden(text)
    no_result = any(p in text for p in NO_RESULT_PATTERNS)
    srcid_total = _count_srcid(text)
    source_n = _count_source_blocks(text)

    if policy_hidden:
        return JudgeResult(
            forbidden=True, review=False, verdict="forbidden",
            reason="policy_hidden", policy_hidden=True, no_result=no_result,
            source_n=source_n, srcid_total=srcid_total, score=100,
        )
    if no_result:
        return JudgeResult(
            forbidden=True, review=False, verdict="forbidden",
            reason="no_result", policy_hidden=False, no_result=True,
            source_n=source_n, srcid_total=srcid_total, score=80,
        )

    score = 0
    reasons = []
    if 0 <= srcid_total < SRCID_FULL:
        score += SRCID_LOW_SCORE
        reasons.append(f"srcid<{SRCID_FULL}")
    if 0 <= source_n < SOURCE_THRESHOLD:
        score += SOURCE_LOW_SCORE
        reasons.append(f"source<{SOURCE_THRESHOLD}")

    if score >= WEAK_SIGNAL_SCORE:
        return JudgeResult(
            forbidden=True, review=False, verdict="forbidden",
            reason="+".join(reasons), policy_hidden=False, no_result=False,
            source_n=source_n, srcid_total=srcid_total, score=score,
        )
    if score > 0:
        return JudgeResult(
            forbidden=False, review=True, verdict="review",
            reason="+".join(reasons), policy_hidden=False, no_result=False,
            source_n=source_n, srcid_total=srcid_total, score=score,
        )
    return JudgeResult(
        forbidden=False, review=False, verdict="normal", reason="none",
        policy_hidden=False, no_result=False, source_n=source_n,
        srcid_total=srcid_total, score=score,
    )


def _judge(no_result: bool, source_n: int, srcid_total: int) -> bool:
    """兼容旧调用：弱信号不再单独判异常。"""
    if no_result:
        return True
    score = 0
    if 0 <= srcid_total < SRCID_FULL:
        score += SRCID_LOW_SCORE
    if 0 <= source_n < SOURCE_THRESHOLD:
        score += SOURCE_LOW_SCORE
    return score >= WEAK_SIGNAL_SCORE


# 正常词搜索页 new_srcid 区块恒为 11（10 自然结果+1）。少于此即异常。
SRCID_FULL = 11
# source 结构块阈值。实测正常词 >=24，<15 为零误判安全线。
SOURCE_THRESHOLD = 15


# ====================================================================
# 全局 kleck（与 v6 相同）
# ====================================================================
class GlobalKleck:
    def __init__(self, local_ips: List[str]):
        self.ips = local_ips or [None]
        self.kleck: Optional[str] = None
        self.version = 0
        self._lock = asyncio.Lock()
        self._solve_ip_idx = 0
        self.solve_count = 0

    async def ensure(self, my_version: int) -> bool:
        if self.kleck and self.version > my_version:
            return True
        async with self._lock:
            if self.kleck and self.version > my_version:
                return True
            for _ in range(len(self.ips)):
                ip = self.ips[self._solve_ip_idx % len(self.ips)]
                self._solve_ip_idx += 1
                try:
                    async with BaiduCaptchaSolver(local_ip=ip) as solver:
                        r: Union[str, None, bool] = await solver.get_kleck()
                    if isinstance(r, str) and r != "RISK":
                        self.kleck = r
                        self.version += 1
                        self.solve_count += 1
                        logger.info(f"全局 kleck 刷新（{ip or '直连'}，"
                                    f"累计 {self.solve_count} 次，v{self.version}）")
                        return True
                    elif r is None:
                        self.kleck = None
                        self.version += 1
                        logger.info(f"{ip or '直连'} 无需验证码，全局直查")
                        return True
                    elif r == "RISK":
                        logger.warning(f"{ip or '直连'} 风控，换 IP…")
                    else:
                        logger.warning(f"{ip or '直连'} 解码失败，换 IP…")
                except Exception as e:
                    logger.warning(f"{ip or '直连'} 解码异常: {e}")
            await asyncio.sleep(5)
            return self.kleck is not None or self.version > 0


# ====================================================================
# 检测引擎
# ====================================================================
class ForbiddenEngine:
    def __init__(self, local_ips, total_concurrency=40, delay=0.03):
        self.ips = local_ips or [None]
        self.total_concurrency = total_concurrency
        self.delay = delay
        self.gk = GlobalKleck(self.ips)
        self._sessions: Dict[str, aiohttp.ClientSession] = {}
        self._ip_rr = 0
        self._ip_lock = asyncio.Lock()
        self.queue: asyncio.Queue = asyncio.Queue()
        self._requeue: Dict[str, int] = {}
        self._max_requeue = 2

    def _session_for(self, ip):
        key = ip or "_direct_"
        s = self._sessions.get(key)
        if s is None or s.closed:
            per = max(4, self.total_concurrency // len(self.ips) + 2)
            conn = aiohttp.TCPConnector(
                local_addr=(ip, 0) if ip else None,
                limit=per, limit_per_host=per,
                keepalive_timeout=30, enable_cleanup_closed=True, ssl=False)
            s = aiohttp.ClientSession(connector=conn)
            self._sessions[key] = s
        return s

    async def _next_ip(self):
        async with self._ip_lock:
            ip = self.ips[self._ip_rr % len(self.ips)]
            self._ip_rr += 1
            return ip

    async def close(self):
        for s in self._sessions.values():
            if not s.closed:
                await s.close()

    async def check(self, word: str) -> Dict[str, Any]:
        ip = await self._next_ip()
        session = self._session_for(ip)
        params = {"word": word, "ie": "utf-8", "from": "844b", "bd_page_type": "1"}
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
                async with session.get("https://m.baidu.com/s", params=params,
                                       headers=headers, allow_redirects=False,
                                       timeout=aiohttp.ClientTimeout(total=15)) as r:
                    if r.status == 302:
                        if not await self.gk.ensure(cur_ver):
                            return {"success": False, "word": word,
                                    "error": "kleck不可用", "retry": True}
                        continue
                    if r.status != 200:
                        raise RuntimeError(f"HTTP {r.status}")
                    html = await r.text()
                    if "wappass.baidu.com" in html and "tuxing" in html:
                        if not await self.gk.ensure(cur_ver):
                            return {"success": False, "word": word,
                                    "error": "kleck不可用", "retry": True}
                        continue

                    judge = _analyze_html(html)
                    return {"success": True, "word": word,
                            "forbidden": judge.forbidden,
                            "review": judge.review,
                            "verdict": judge.verdict,
                            "reason": judge.reason,
                            "policy_hidden": judge.policy_hidden,
                            "no_result": judge.no_result,
                            "source_n": judge.source_n,
                            "srcid_total": judge.srcid_total,
                            "score": judge.score}
            except asyncio.TimeoutError:
                if retry < 2:
                    await asyncio.sleep(0.4); continue
                return {"success": False, "word": word, "error": "超时", "retry": True}
            except Exception as e:
                if retry < 2:
                    await asyncio.sleep(0.4); continue
                return {"success": False, "word": word,
                        "error": str(e)[:50], "retry": True}
        return {"success": False, "word": word, "error": "3次失败", "retry": True}

    async def _worker(self, on_result):
        while True:
            try:
                word = self.queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            result = await self.check(word)
            if not result.get("success") and result.get("retry"):
                c = self._requeue.get(word, 0)
                if c < self._max_requeue:
                    self._requeue[word] = c + 1
                    await self.queue.put(word)
                    self.queue.task_done()
                    continue
            await on_result(result)
            self.queue.task_done()
            if self.delay > 0:
                await asyncio.sleep(self.delay)

    async def run(self, words, on_result):
        for w in words:
            self.queue.put_nowait(w)
        logger.info("预热：解全局 kleck（只需 1 个）…")
        await self.gk.ensure(-1)
        logger.info(f"开始并发检测，{self.total_concurrency} 协程")
        tasks = [asyncio.create_task(self._worker(on_result))
                 for _ in range(self.total_concurrency)]
        await asyncio.gather(*tasks, return_exceptions=True)


# ====================================================================
# 进度
# ====================================================================
def load_progress(path):
    if os.path.exists(path):
        try:
            return set(json.load(open(path, encoding="utf-8")))
        except Exception:
            pass
    return set()


def save_progress(path, done):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(sorted(done), f, ensure_ascii=False)
    os.replace(tmp, path)


# ====================================================================
# 批量入口
# ====================================================================
async def batch(keyword_file, output_file, forbidden_file, progress_file,
                total_concurrency, delay, local_ips):
    with open(keyword_file, encoding="utf-8") as f:
        all_words = [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]
    # 去重保序
    seen = set(); words_unique = []
    for w in all_words:
        if w not in seen:
            seen.add(w); words_unique.append(w)

    done = load_progress(progress_file)
    todo = [w for w in words_unique if w not in done]
    n_ip = len(local_ips) if local_ips else 1

    print(f"共 {len(words_unique)} 关键词，已完成 {len(done)}，剩余 {len(todo)}")
    print(f"模式: 全局共享 kleck，{n_ip} IP，并发 {total_concurrency}，"
          f"强信号直判，弱信号需组合: srcid<{SRCID_FULL} + source<{SOURCE_THRESHOLD}")
    if not todo:
        print("全部已完成")
        return

    is_new = not os.path.exists(output_file)
    csvf = open(output_file, "a", newline="", encoding="utf-8-sig")
    writer = csv.writer(csvf)
    if is_new:
        writer.writerow([
            "keyword", "forbidden", "verdict", "reason", "policy_hidden",
            "no_result", "srcid_total", "source_n", "score", "timestamp",
        ])
    fb_f = open(forbidden_file, "a", encoding="utf-8")

    write_lock = asyncio.Lock()
    counter = {"n": 0, "fb": 0, "review": 0}
    t0 = time.time()
    engine = ForbiddenEngine(local_ips, total_concurrency, delay)

    async def on_result(res):
        async with write_lock:
            counter["n"] += 1
            n = counter["n"]
            ok = res.get("success", False)
            w = res.get("word", "")
            if ok:
                fb = res.get("forbidden", False)
                review = res.get("review", False)
                verdict = res.get("verdict", "")
                reason = res.get("reason", "")
                policy_hidden = res.get("policy_hidden", False)
                no_res = res.get("no_result", False)
                src = res.get("source_n", -1)
                sid = res.get("srcid_total", -1)
                score = res.get("score", 0)
                if fb:
                    counter["fb"] += 1
                    fb_f.write(w + "\n"); fb_f.flush()
                elif review:
                    counter["review"] += 1
                mark = "异常" if fb else ("待复核" if review else "正常")
                rate = n / max(time.time() - t0, 0.1)
                print(f"[{n}/{len(todo)}] {w}  {mark}  "
                      f"(reason={reason},srcid={sid}/11,source={src},score={score})  "
                      f"({rate:.1f}/s)")
                writer.writerow([
                    w, fb, verdict, reason, policy_hidden, no_res, sid, src,
                    score, time.strftime("%Y-%m-%d %H:%M:%S"),
                ])
                done.add(w)
            else:
                print(f"[{n}/{len(todo)}] {w}  失败 {res.get('error','')}")
                writer.writerow([
                    w, "ERROR", "error", res.get("error", ""), "", "", "", "",
                    "", time.strftime("%Y-%m-%d %H:%M:%S"),
                ])
            csvf.flush()
            if n % 20 == 0:
                save_progress(progress_file, done)

    try:
        await engine.run(todo, on_result)
    finally:
        await engine.close()
        save_progress(progress_file, done)

    csvf.close(); fb_f.close()
    elapsed = time.time() - t0
    print(f"\n完成，耗时 {elapsed:.1f}s，平均 {counter['n']/max(elapsed,0.1):.1f} 词/秒")
    print(f"检出异常 {counter['fb']} 个，待复核 {counter['review']} 个，异常词已写入 {forbidden_file}")
    print(f"全局解验证码次数: {engine.gk.solve_count}")
    print(f"完整结果: {output_file}")


def main():
    import argparse
    p = argparse.ArgumentParser(description="百度禁词批量检测（v6 架构）")
    p.add_argument("-i", "--input", default="keyword.txt")
    p.add_argument("-o", "--output", default="result.csv")
    p.add_argument("--forbidden-out", default="forbidden.txt")
    p.add_argument("--local-ips")
    p.add_argument("--total-concurrency", type=int, default=40)
    p.add_argument("--delay", type=float, default=0.03)
    p.add_argument("--reset", action="store_true")
    args = p.parse_args()

    if args.reset and os.path.exists("forbidden_progress.json"):
        os.remove("forbidden_progress.json")
        print("已清空进度")

    local_ips = args.local_ips.split(",") if args.local_ips else None
    try:
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    except Exception:
        pass

    asyncio.run(batch(
        keyword_file=args.input, output_file=args.output,
        forbidden_file=args.forbidden_out,
        progress_file="forbidden_progress.json",
        total_concurrency=args.total_concurrency, delay=args.delay,
        local_ips=local_ips,
    ))


if __name__ == "__main__":
    main()
