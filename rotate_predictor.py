"""
百度旋转验证码角度预测器
直接加载 ONNX 模型预测旋转角度，无需单独启动 FastAPI 服务。

用法：
    predictor = RotatePredictor("/path/to/rotate.onnx")
    angle = predictor.predict_from_bytes(img_bytes)   # 返回 0-359 整数
"""

import cv2
import numpy as np
import onnxruntime as ort
from torchvision import transforms as T


class RotatePredictor:
    """加载 rotate.onnx，输入图片字节，输出旋转角度（0-359）"""

    def __init__(self, onnx_path: str):
        self.transform = T.Compose([
            T.ToTensor(),
            T.Normalize(mean=[0.485, 0.456, 0.406],
                        std=[0.229, 0.224, 0.225]),
        ])
        self.session = ort.InferenceSession(
            onnx_path, providers=["CPUExecutionProvider"]
        )

    @staticmethod
    def _to_rgb(im: np.ndarray) -> np.ndarray:
        if len(im.shape) == 2:
            return cv2.cvtColor(im, cv2.COLOR_GRAY2RGB)
        if im.shape[2] == 4:
            return cv2.cvtColor(im, cv2.COLOR_BGRA2RGB)
        return cv2.cvtColor(im, cv2.COLOR_BGR2RGB)

    def predict(self, img: np.ndarray) -> int:
        """输入 OpenCV 图片 (numpy)，返回角度"""
        img = cv2.resize(img, (128, 128))
        img = self._to_rgb(img)
        # 圆形掩码：只保留中心圆内的像素
        mask = np.zeros((128, 128), dtype=np.uint8)
        cv2.circle(mask, (64, 64), 64, 255, -1)
        img[mask != 255] = 0
        x = self.transform(img).unsqueeze(0).numpy()
        loc = self.session.run(None, {"input": x})[0]
        return int(np.argmax(loc, axis=1)[0])

    def predict_from_bytes(self, img_bytes: bytes) -> int:
        """输入图片原始字节，返回角度"""
        arr = np.frombuffer(img_bytes, np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        return self.predict(img)
