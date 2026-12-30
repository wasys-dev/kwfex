import json
import re
import sys
from pathlib import Path

from PIL import Image

root = Path(sys.argv[1])
frames = []
for path in sorted(root.glob("frame-*.png")):
    match = re.fullmatch(r"frame-([0-9]+(?:\.[0-9]+)?)s\.png", path.name)
    if not match:
        continue
    with Image.open(path) as source:
        image = source.convert("RGB")
        width, height = image.size
        pixels = list(image.getdata())
        count = len(pixels)
        black = sum(1 for pixel in pixels if max(pixel) <= 8) / count
        mean = sum(sum(pixel) for pixel in pixels) / (3 * count)
        colors = len(set(pixels))
        frames.append(
            {
                "name": path.name,
                "seconds": float(match.group(1)),
                "width": width,
                "height": height,
                "rgb": list(image.getpixel((width // 2, height // 2))),
                "black": round(black, 4),
                "mean": round(mean, 2),
                "colors": colors,
            }
        )

print(json.dumps({"frames": frames}, sort_keys=True))
