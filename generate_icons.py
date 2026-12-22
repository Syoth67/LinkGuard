"""
LinkGuard Icon Generator
Run: pip install Pillow && python generate_icons.py
Generates shield icons at 16x16, 48x48, 128x128
"""
try:
    from PIL import Image, ImageDraw, ImageFont
    import os, math

    def draw_shield(size, bg="#0f0f1a", accent="#00b4d8", text_color="#ffffff"):
        img = Image.new("RGBA", (size, size), (0,0,0,0))
        d = ImageDraw.Draw(img)
        m = size * 0.08
        w, h = size - m*2, size - m*2
        cx, cy = size/2, size/2

        # Shield polygon
        pts = [
            (cx, m),
            (size-m, m + h*0.15),
            (size-m, m + h*0.55),
            (cx, size-m),
            (m, m + h*0.55),
            (m, m + h*0.15),
        ]
        d.polygon(pts, fill="#1a2a4a")
        
        # Border
        border = [(x, y) for x, y in pts]
        d.line(border + [border[0]], fill=accent, width=max(1, size//16))

        # Checkmark
        if size >= 32:
            s = size * 0.25
            check = [
                (cx - s*0.5, cy + s*0.1),
                (cx - s*0.1, cy + s*0.5),
                (cx + s*0.5, cy - s*0.4),
            ]
            d.line(check, fill=text_color, width=max(2, size//12))

        return img

    os.makedirs("icons", exist_ok=True)
    for sz in [16, 48, 128]:
        img = draw_shield(sz)
        img.save(f"icons/icon{sz}.png", "PNG")
        print(f"Generated icons/icon{sz}.png")
    print("Icons generated successfully!")

except ImportError:
    print("Pillow not installed. Run: pip install Pillow")
    print("Or use any 16/48/128px PNG as placeholder icons.")
    # Create minimal placeholder PNGs
    import struct, zlib, os
    os.makedirs("icons", exist_ok=True)
    def make_png(size, r, g, b):
        def chunk(name, data):
            c = zlib.crc32(name + data) & 0xffffffff
            return struct.pack('>I', len(data)) + name + data + struct.pack('>I', c)
        IHDR = chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 2, 0, 0, 0))
        raw = b''.join(b'\x00' + bytes([r, g, b] * size) for _ in range(size))
        IDAT = chunk(b'IDAT', zlib.compress(raw))
        IEND = chunk(b'IEND', b'')
        return b'\x89PNG\r\n\x1a\n' + IHDR + IDAT + IEND
    for sz in [16, 48, 128]:
        with open(f"icons/icon{sz}.png", "wb") as f:
            f.write(make_png(sz, 0, 180, 216))  # cyan color
        print(f"Created placeholder icons/icon{sz}.png")
