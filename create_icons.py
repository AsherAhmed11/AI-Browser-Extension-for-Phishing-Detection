"""Generate extension icons from source image."""
import os
import sys

try:
    from PIL import Image
except ImportError:
    print("Pillow not found, creating placeholder icons...")
    # Create simple colored PNG icons as fallback
    import struct
    import zlib

    def create_png(width, height, r, g, b):
        """Create a minimal solid-color PNG."""
        def chunk(chunk_type, data):
            c = chunk_type + data
            return struct.pack('>I', len(data)) + c + struct.pack('>I', zlib.crc32(c) & 0xFFFFFFFF)

        header = b'\x89PNG\r\n\x1a\n'
        ihdr = chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0))
        
        raw_data = b''
        for _ in range(height):
            raw_data += b'\x00' + bytes([r, g, b]) * width
        
        idat = chunk(b'IDAT', zlib.compress(raw_data))
        iend = chunk(b'IEND', b'')
        return header + ihdr + idat + iend

    icons_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "extension", "icons")
    os.makedirs(icons_dir, exist_ok=True)
    
    for size in [16, 48, 128]:
        png_data = create_png(size, size, 99, 102, 241)  # Indigo color
        path = os.path.join(icons_dir, f"icon{size}.png")
        with open(path, "wb") as f:
            f.write(png_data)
        print(f"Created placeholder icon{size}.png")
    
    sys.exit(0)

# Use generated icon
script_dir = os.path.dirname(os.path.abspath(__file__))

# Try to find the generated icon
home = os.path.expanduser("~")
gemini_dir = os.path.join(home, ".gemini", "antigravity", "brain", "f62e46a5-a422-4fa5-8452-9f258f4aa717")

source_img = None
for f in os.listdir(gemini_dir):
    if f.startswith("extension_icon") and f.endswith(".png"):
        source_img = os.path.join(gemini_dir, f)
        break

if source_img is None:
    print("Source icon not found, using placeholder")
    source_img = None

icons_dir = os.path.join(script_dir, "extension", "icons")
os.makedirs(icons_dir, exist_ok=True)

if source_img:
    img = Image.open(source_img)
    for size in [16, 48, 128]:
        resized = img.resize((size, size), Image.LANCZOS)
        resized.save(os.path.join(icons_dir, f"icon{size}.png"))
        print(f"Created icon{size}.png ({size}x{size})")
else:
    # Fallback: create colored placeholders
    for size in [16, 48, 128]:
        img = Image.new("RGB", (size, size), (99, 102, 241))
        img.save(os.path.join(icons_dir, f"icon{size}.png"))
        print(f"Created placeholder icon{size}.png")

print("Done!")
