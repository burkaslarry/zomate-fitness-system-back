"""[F007][S002] CVE-2026-137940 must not crash the image worker."""

import subprocess
import sys


def test_imagemath_int32_min_does_not_crash():
    """[F007][S002] Exercise upstream overflow cases in an isolated process."""
    code = '''
from PIL import Image, ImageMath
a = Image.new("I", (1, 1), -(2**31))
b = Image.new("I", (1, 1), -1)
assert ImageMath.lambda_eval(lambda x: x["a"] / x["b"], a=a, b=b).getpixel((0, 0)) == -(2**31)
assert ImageMath.lambda_eval(lambda x: x["a"] % x["b"], a=a, b=b).getpixel((0, 0)) == 0
'''
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
