"""
测试：一次验证码能否换多个 kleck？多个 kleck 是否更耐用？

验证两个假设：
  假设1：解一次角度拿到 verify_url(s.url) 后，多次访问它能拿到多个【不同】kleck
  假设2：多个 kleck 轮换使用，是否比单个 kleck 扛更高并发/更久

用法：
  python3 test_multi_kleck.py 172.21.0.5,172.21.0.10,172.21.0.12,172.21.0.13
"""

import sys
import time
import asyncio
import aiohttp
from loguru import logger

from baidu_captcha import BaiduCaptchaSolver, RiskControlError

MOBILE_UA = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) "
             "AppleWebKit/605.1.15 (KHTML, like Gecko) "
             "Version/18.5 Mobile/15E148 Safari/604.1")


async def harvest_klecks(solve_ip, n_visits=30):
    """解一次角度，反复访问 verify_url，收集所有拿到的 kleck"""
    async with BaiduCaptchaSolver(local_ip=solve_ip) as solver:
        # 先触发验证码拿 angle_url
        r = await solver.session.get(
            "https://m.baidu.com/s?word=%E5%A4%A9%E6%B0%94&ie=utf-8&from=844b&bd_page_type=1",
            follow_redirects=False)
        angle_url = ""
        if r.status_code in (301, 302):
            angle_url = r.headers.get("location", "")
        if "tuxing_v2" not in angle_url:
            print("当前 IP 未触发验证码，无法测试（换个时段或 IP 重试）")
            return []

        # 解角度拿 verify_url
        try:
            verify_url = await solver.solve(angle_url)
        except RiskControlError:
            print("风控拦截，换 IP 重试")
            return []
        if not verify_url:
            print("解角度失败")
            return []

        print(f"✅ 解出 verify_url，开始反复访问 {n_visits} 次收集 kleck\n")
        klecks = []
        for i in range(1, n_visits + 1):
            try:
                rr = await solver.session.get(verify_url, follow_redirects=False)
                k = rr.cookies.get("kleck") or solver.session.cookies.get("kleck")
                status = rr.status_code
                klecks.append(k)
                print(f"  第{i:>2}次: status={status}  kleck={str(k)[:24] if k else 'None'}")
            except Exception as e:
                print(f"  第{i:>2}次: 异常 {e}")
                klecks.append(None)
            await asyncio.sleep(0.2)
        return [k for k in klecks if k]


async def test_durability(klecks, ips, n_queries=60):
    """用收集到的 kleck 轮换查询，看能撑多少次不被 302"""
    if not klecks:
        return
    uniq = list(dict.fromkeys(klecks))   # 去重保序
    print(f"\n{'='*60}")
    print(f"收集到 {len(klecks)} 个 kleck，去重后 {len(uniq)} 个不同")
    print(f"{'='*60}")

    if len(uniq) == 1:
        print("⚠ 所有访问拿到的是【同一个】kleck → 多访问无意义，verify_url 复用同一 cookie")
    else:
        print(f"✅ 拿到 {len(uniq)} 个不同 kleck，测试轮换耐用性")

    # 用去重后的 kleck 轮换，连续查询，看失效率
    test_words = ["seo", "网站建设", "关键词优化", "百度排名", "搜索引擎"]
    connector = aiohttp.TCPConnector(local_addr=(ips[0], 0) if ips[0] else None, ssl=False)
    async with aiohttp.ClientSession(connector=connector) as sess:
        ok = blocked = 0
        for i in range(n_queries):
            k = uniq[i % len(uniq)]
            w = test_words[i % len(test_words)]
            headers = {"User-Agent": MOBILE_UA, "Cookie": f"kleck={k}",
                       "Accept-Encoding": "gzip, deflate",
                       "Referer": "https://m.baidu.com/"}
            params = {"word": w, "ie": "utf-8", "from": "844b", "bd_page_type": "1"}
            try:
                async with sess.get("https://m.baidu.com/s", params=params,
                                    headers=headers, allow_redirects=False,
                                    timeout=aiohttp.ClientTimeout(total=10)) as r:
                    if r.status == 200:
                        ok += 1
                    elif r.status == 302:
                        blocked += 1
            except Exception:
                pass
        print(f"\n轮换查询 {n_queries} 次: 成功 {ok}, 被拦(302) {blocked}")
        print(f"失效率: {blocked/n_queries*100:.0f}%")


async def main(ips):
    klecks = await harvest_klecks(ips[0], n_visits=30)
    await test_durability(klecks, ips)
    print(f"\n{'='*60}\n结论判读：")
    print("  - 若去重后只有 1 个 → 多访问无意义，verify_url 给的是固定 kleck")
    print("  - 若有多个且轮换后失效率低 → 值得存一批，能扛更高并发")
    print("  - 若有多个但失效率仍高 → 多 kleck 也救不了，瓶颈在别处")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("用法: python3 test_multi_kleck.py IP1,IP2,IP3,IP4")
        sys.exit(1)
    ips = sys.argv[1].split(",")
    asyncio.run(main(ips))
