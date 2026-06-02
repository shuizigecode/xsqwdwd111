"""
百度旋转验证码破解模块（还原原始可用版本）

完整 /cap/ 流程：
  1. /cap/init   → 获取 tk、as（as 推导出 AES 密钥）
  2. /cap/style  → 获取验证码图片 URL、backstr、工作量证明参数
  3. 下载图片    → ONNX 模型预测旋转角度（rotate_predictor.py）
  4. /cap/log    → 提交伪造的鼠标轨迹指纹 + 角度（AES-ECB 加密 fs）
  5. /cap/c      → 换取验证通过 URL → 访问后 Set-Cookie 里拿 kleck

依赖：httpx, pycryptodome, onnxruntime, opencv-python, torchvision, numpy, Pillow
"""

import time
import json
import asyncio
import random
import hashlib
import base64
from typing import Optional, Union

import httpx
from loguru import logger
from Crypto.Cipher import AES
from Crypto.Hash import keccak

from rotate_predictor import RotatePredictor


# ── ONNX 预测器（全局单例，避免重复加载模型）────────────
_predictor: Optional[RotatePredictor] = None


def _get_predictor() -> RotatePredictor:
    global _predictor
    if _predictor is None:
        _predictor = RotatePredictor("rotate.onnx")
        logger.info("ONNX 旋转模型加载成功")
    return _predictor


class RiskControlError(Exception):
    """风控拦截：IP 被百度标记为高风险，验证码无论角度对错都会被拒"""
    pass


class BaiduCaptchaSolver:
    """
    get_kleck() 返回：
      str   → kleck 值（成功）
      None  → 未触发验证码（IP 正常，无需 kleck）
      False → 触发了验证码但求解失败
    """

    # 验证码 app key（m.baidu.com 的固定 ak）
    AK = "248b24c134a6b4f52ee85f8b9577d4a8"

    UA = (
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "Version/18.5 Mobile/15E148 Safari/604.1"
    )

    def __init__(self, local_ip: str = None, main_session=None):
        """
        local_ip    : 绑定出口 IP（多 IP 场景，需和查询用的 IP 一致）
        main_session: 兼容旧调用，忽略（本类使用自己的 httpx 会话）
        """
        self.ua = self.UA
        self.s_tk = ""
        self.aes_key = ""
        self.viewlog_time = 0

        transport = None
        if local_ip:
            transport = httpx.AsyncHTTPTransport(local_address=local_ip)
        self.session = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(15.0),
            verify=False,
            follow_redirects=False,
            headers={"User-Agent": self.ua},
        )

        # 提交验证用 headers（passport / wappass 的 XHR）
        self.cap_headers = {
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://wappass.baidu.com",
            "Pragma": "no-cache",
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
            "User-Agent": self.ua,
            "X-Requested-With": "XMLHttpRequest",
        }
        self.verify_headers = {
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "Content-Type": "application/json;charset=UTF-8",
            "Origin": "https://wappass.baidu.com",
            "Pragma": "no-cache",
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
            "User-Agent": self.ua,
            "X-Requested-With": "XMLHttpRequest",
        }
        self.img_headers = {
            "Accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "Pragma": "no-cache",
            "Referer": "https://wappass.baidu.com/",
            "Sec-Fetch-Dest": "image",
            "Sec-Fetch-Mode": "no-cors",
            "Sec-Fetch-Site": "same-site",
            "User-Agent": self.ua,
        }

    async def close(self):
        try:
            await self.session.aclose()
        except Exception:
            pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        await self.close()

    # ========== 加密工具 ==========

    @staticmethod
    def _pencode(spin_0: str, count: int) -> dict:
        """SHA1 工作量证明：找 nonce 使 SHA1(spin_0+nonce) 前 count 位为 0"""
        target = "0" * count
        start = time.time_ns() // 1000
        n = 0
        while True:
            h = hashlib.sha1((spin_0 + str(n)).encode()).hexdigest()[:count]
            if h == target:
                break
            n += 1
        elapsed = time.time_ns() // 1000 - start
        return {"t": elapsed, "an": n}

    @staticmethod
    def _get_key(as_value: str) -> str:
        """根据 as 末位字符选择哈希算法，生成 16 字节 AES 密钥"""
        groups = {
            "md5":       "ABCDEFGabcdefg",
            "sha1":      "HIJKLMNhijklmn",
            "sha256":    "OPQRSTopqrst",
            "sha512":    "UVWXYZuvwxyz",
            "keccak256": "01234",
            "keccak512": "56789",
        }
        e = as_value + "appsapi2"
        r = as_value[-1]
        for algo, chars in groups.items():
            if r in chars:
                if algo == "md5":
                    return hashlib.md5(e.encode()).hexdigest()[:16]
                elif algo == "sha1":
                    return hashlib.sha1(e.encode()).hexdigest()[:16]
                elif algo == "sha256":
                    return hashlib.sha256(e.encode()).hexdigest()[:16]
                elif algo == "sha512":
                    return hashlib.sha512(e.encode()).hexdigest()[:16]
                elif algo == "keccak256":
                    k = keccak.new(digest_bits=256)
                    k.update(e.encode())
                    return k.hexdigest()[:16]
                elif algo == "keccak512":
                    k = keccak.new(digest_bits=512)
                    k.update(e.encode())
                    return k.hexdigest()[:16]
        # 兜底：默认 md5
        return hashlib.md5(e.encode()).hexdigest()[:16]

    @staticmethod
    def _encrypt_ecb(key: str, plaintext: str) -> str:
        """AES-ECB 加密 + base64"""
        cipher = AES.new(key.encode(), AES.MODE_ECB)
        data = plaintext.encode()
        pad_len = (AES.block_size - len(data) % AES.block_size) % AES.block_size
        encrypted = cipher.encrypt(data + b"\x00" * pad_len)
        return base64.b64encode(encrypted).decode()

    def _build_fs(self, backstr: str, ac_c: float, as_value: str, anti: dict) -> str:
        """构造伪造的鼠标轨迹 + 指纹，两层 AES-ECB 加密"""
        t = int(time.time() * 1000)
        mv = [
            {"t": t + random.randint(i * 500, i * 500 + 500),
             "fx": random.randint(840, 950),
             "fy": random.randint(270, 380)}
            for i in range(7)
        ]
        payload = {
            "common": {
                "cl": [], "mv": [], "sc": [], "kb": [],
                "sb": [], "sd": [], "sm": [],
                "cr": {
                    "screenTop": 0, "screenLeft": 0,
                    "clientWidth": 477, "clientHeight": 919,
                    "screenWidth": 1920, "screenHeight": 1080,
                    "availWidth": 1920, "availHeight": 1040,
                    "outerWidth": 1920, "outerHeight": 1040,
                    "scrollWidth": 1135, "scrollHeight": 1135,
                },
                "simu": 0,
            },
            "backstr": backstr,
            "captchalist": {
                "spin-0": {
                    "mv": mv,
                    "ac_c": ac_c,
                    "p": anti,
                    "cr": {"left": 532, "top": 297, "width": 290, "height": 280},
                    "back": {"left": 601, "top": 341, "width": 152, "height": 152},
                }
            },
        }
        common_en = self._encrypt_ecb(
            self.aes_key, json.dumps(payload, separators=(",", ":"))
        )
        body_dic = {"common_en": common_en, "backstr": backstr}
        return self._encrypt_ecb(
            self.aes_key, json.dumps(body_dic, separators=(",", ":"))
        )

    # ========== 验证流程各步骤 ==========

    async def _cap_init(self, angle_url: str) -> tuple:
        """步骤 1：/cap/init → 获取 tk 和 as"""
        data = {
            "_": self.viewlog_time,
            "refer": angle_url,
            "ak": self.AK, "ver": "2",
            "qrsign": "", "scene": "",
            "ds": "", "tk": "", "as": "",
            "reinit": "0",
        }
        r = await self.session.post(
            "https://wappass.baidu.com/cap/init",
            data=data, headers=self.cap_headers,
        )
        d = r.json()["data"]
        self.s_tk = d["tk"]
        self.aes_key = self._get_key(d["as"])
        return d["tk"], d["as"]

    async def _cap_style(self, tk: str, angle_url: str) -> tuple:
        """步骤 2：/cap/style → 图片 URL + backstr + 工作量证明参数"""
        data = {
            "_": str(self.viewlog_time + 1),
            "refer": angle_url,
            "ak": self.AK, "tk": tk,
            "scene": "", "isios": "0",
            "type": "", "ver": "2",
        }
        r = await self.session.post(
            "https://passport.baidu.com/cap/style",
            data=data, headers=self.cap_headers,
        )
        info = r.json()["data"]
        backstr = info["backstr"]
        img_url = info["captchalist"][0]["source"]["back"]["path"]
        ext = info.get("ext", {}).get("p", {}).get("q", {}).get("spin-0")
        anti = {}
        if ext:
            c_val = int(info["ext"]["p"]["c"])
            anti = self._pencode(ext, c_val)
        return backstr, img_url, anti

    async def _download_and_predict(self, img_url: str) -> int:
        """步骤 3：下载验证码图片 → ONNX 模型预测角度"""
        r = await self.session.get(img_url, headers=self.img_headers)
        predictor = _get_predictor()
        return predictor.predict_from_bytes(r.content)

    async def _cap_log(self, backstr: str, angle: int, tk: str,
                       as_value: str, anti: dict, angle_url: str) -> dict:
        """步骤 4：/cap/log → 提交验证结果"""
        ac_c = round(angle / 360, 2)
        fs = self._build_fs(backstr, ac_c, as_value, anti)
        data = {
            "_": str(self.viewlog_time + 3),
            "refer": angle_url,
            "ak": self.AK, "as": as_value,
            "scene": "", "tk": tk,
            "ver": "2", "cv": "submit",
            "typeid": "spin-0", "fs": fs,
        }
        r = await self.session.post(
            "https://passport.baidu.com/cap/log",
            data=data, headers=self.cap_headers,
        )
        try:
            result = r.json()["data"]
            if result.get("op") == 1 and result.get("tk") == self.s_tk:
                return result
            return {}
        except Exception as e:
            logger.warning(f"/cap/log 响应解析失败: {e}, raw={r.text[:200]}")
            return {}

    async def _cap_submit(self, captcha_result: dict, angle_url: str) -> tuple:
        """
        步骤 5：/cap/c → 换取验证通过 URL
        返回 (verify_url, status)：
          status="ok"    → 成功，verify_url 有值
          status="risk"  → 风控拦截（存在安全风险）
          status="wrong" → 角度错误或其他失败
        """
        data = {
            "tk": self.s_tk,
            "ds": captcha_result["ds"],
            "qrsign": "",
            "refer": angle_url,
        }
        r = await self.session.post(
            f"https://wappass.baidu.com/cap/c?ak={self.AK}",
            json=data, headers=self.verify_headers,
        )
        try:
            resp_json = r.json()
            logger.debug(f"/cap/c 响应: {json.dumps(resp_json, ensure_ascii=False)[:300]}")
            data_node = resp_json.get("data", {})
            url = data_node.get("s", {}).get("url")
            if url:
                return url, "ok"
            # 检测风控信号
            reason = data_node.get("f", {}).get("reason", "")
            if "安全风险" in reason or "风险" in reason:
                return None, "risk"
            return None, "wrong"
        except Exception as e:
            logger.warning(f"/cap/c 响应解析失败: {e}")
            return None, "wrong"

    # ========== 对外接口 ==========

    async def solve(self, angle_url: str, max_retries: int = 50,
                    risk_threshold: int = 15) -> Optional[str]:
        """
        完整求解：输入验证码页面 URL，返回验证通过后的跳转 URL，失败返回 None。

        模型识别率约 20-30%，故重试多次。
        注意："存在安全风险"恰恰说明角度蒙对了（角度错会在 /cap/log 被挡），
        只是 IP 信誉不足被风控。这种情况应继续重试碰运气，而非提前放弃。
        仅当累计风控次数达到 risk_threshold（说明该 IP 确实被重点盯防）才放弃。
        """
        self.viewlog_time = int(time.time() * 1000)
        self.cap_headers["Referer"] = angle_url
        self.verify_headers["Referer"] = angle_url

        try:
            tk, as_value = await self._cap_init(angle_url)
        except Exception as e:
            logger.warning(f"/cap/init 失败: {e}")
            return None

        risk_count = 0
        for attempt in range(1, max_retries + 1):
            try:
                backstr, img_url, anti = await self._cap_style(tk, angle_url)
                angle = await self._download_and_predict(img_url)
                logger.debug(f"验证码预测角度: {angle}°（第 {attempt} 次）")

                captcha = await self._cap_log(
                    backstr, angle, tk, as_value, anti, angle_url
                )
                if not captcha:
                    continue

                verify_url, status = await self._cap_submit(captcha, angle_url)
                if status == "ok" and verify_url:
                    logger.info(f"验证码通过（第 {attempt} 次）")
                    return verify_url
                elif status == "risk":
                    risk_count += 1
                    # 累计风控次数过多才放弃（说明 IP 真的被重点盯防）
                    if risk_count >= risk_threshold:
                        raise RiskControlError(
                            f"累计 {risk_count} 次被风控拦截，"
                            "该 IP 已被百度重点盯防，提前终止"
                        )
            except RiskControlError:
                raise
            except Exception as e:
                logger.debug(f"验证码求解异常（第 {attempt} 次）: {e}")
            # 人类化节奏：每次尝试之间小停顿
            await asyncio.sleep(random.uniform(0.3, 0.8))

        logger.error(f"验证码求解失败，已重试 {max_retries} 次")
        return None

    async def get_kleck(self, angle_url: str = None) -> Union[str, None, bool]:
        """
        获取一个 kleck Cookie 值。
          str   → 成功
          None  → 未触发验证码（IP 正常）
          False → 触发了但求解失败
        """
        if not angle_url:
            try:
                r = await self.session.get(
                    "https://m.baidu.com/s?word=%E5%A4%A9%E6%B0%94&ie=utf-8&from=844b&bd_page_type=1",
                    follow_redirects=False,
                )
            except Exception as e:
                logger.warning(f"触发验证码请求失败: {e}")
                return False
            if r.status_code in (301, 302):
                angle_url = r.headers.get("location", "")
            if not angle_url or "tuxing_v2" not in angle_url:
                # 没触发验证码，IP 当前正常
                return None

        try:
            verify_url = await self.solve(angle_url)
        except RiskControlError as e:
            logger.error(f"风控拦截：{e}")
            return "RISK"   # 特殊标记：IP 被风控，不是普通失败
        if not verify_url:
            return False

        # 访问验证通过 URL → Set-Cookie 里有 kleck
        try:
            r = await self.session.get(verify_url, follow_redirects=False)
        except Exception as e:
            logger.warning(f"访问 verify_url 失败: {e}")
            return False

        # httpx 已把 Set-Cookie 解析进 cookies
        kleck = r.cookies.get("kleck") or self.session.cookies.get("kleck")
        if not kleck:
            # 兜底：手动从原始头解析
            raw = r.headers.get("set-cookie", "")
            for part in raw.split(", "):
                if part.strip().startswith("kleck="):
                    kleck = part.split(";")[0].split("=", 1)[1]
                    break
        return kleck or False
