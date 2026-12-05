"""Synthetic controlled fixture for the BOMBridge connection layer (not a real project; never executed)."""
import hashlib
import urllib.request

import onnxruntime

MODEL_URL = "https://models.example.org/detector/v1/detector.onnx"
MODEL_PATH = "/tmp/detector.onnx"


def fetch_model():
    urllib.request.urlretrieve(MODEL_URL, MODEL_PATH)
    return MODEL_PATH


def model_digest(path):
    with open(path, "rb") as handle:
        return hashlib.md5(handle.read()).hexdigest()


def load():
    return onnxruntime.InferenceSession(fetch_model())
