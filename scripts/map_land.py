"""Generate the one-bit land tint for the Map tab, from the repo root.

Input is Natural Earth 1:110m land (public domain), v5.1.2
https://github.com/nvkelso/natural-earth-vector/blob/v5.1.2/geojson/ne_110m_land.geojson
Run python3 scripts/map_land.py path/to/ne_110m_land.geojson
"""
import json
import math
import sys
from pathlib import Path

# One bit per degree, north to south, sampling the center of each pixel.
mask = bytearray(360 * 180 // 8)
for feature in json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["features"]:
    polygon = feature["geometry"]
    assert polygon["type"] == "Polygon"
    for row in range(180):
        lat = 89.5 - row
        crossings = []
        for ring in polygon["coordinates"]:
            for (x, y), (u, v) in zip(ring, ring[1:]):
                if (y > lat) != (v > lat):
                    lon = x + (lat - y) * (u - x) / (v - y)
                    crossings.append(math.ceil(lon + 179.5))
        crossings.sort()
        assert len(crossings) % 2 == 0
        for start, end in zip(crossings[::2], crossings[1::2]):
            for col in range(start, end):
                mask[row * 45 + col // 8] |= 1 << (col % 8)
Path("src/ui/tabs/map/land.bin").write_bytes(mask)
