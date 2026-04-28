import os
import subprocess
from PIL import Image

# Requires cairosvg or similar to rasterize SVG?
# Since we don't have cairosvg installed in this restricted env, 
# I will make a decision: I will rely on the user having a way to view the SVG directly in the browser.
# But for favicon.ico, we need a raster.
# I will generate a HIGH QUALITY PNG using the previous drawing logic but updated to match the SVG look (Neon V2)
# because converting SVG to PNG in standard python without extra libs is hard.

from PIL import Image, ImageDraw, ImageFilter, ImageOps

def draw_vivid_icon():
    size = 1024
    img = Image.new('RGBA', (size, size), (0,0,0,0)) # Transparent BG
    draw = ImageDraw.Draw(img)
    
    # Colors
    neon_green = (41, 253, 83)
    core_green = (100, 255, 150)
    
    # Center
    cx, cy = size//2, size//2
    r = 350 # Bigger
    
    # Isometric Points
    p_top = (cx, cy - r)
    p_right = (cx + r*0.866, cy - r*0.5)
    p_bottom = (cx, cy + r)
    p_left = (cx - r*0.866, cy - r*0.5)
    p_center = (cx, cy)
    p_bottom_right = (cx + r*0.866, cy + r*0.5)
    p_bottom_left = (cx - r*0.866, cy + r*0.5)
    
    width = 20
    
    # Draw Hexagon Outline (Cube Outline)
    points = [p_top, p_right, p_bottom_right, p_bottom, p_bottom_left, p_left]
    draw.polygon(points, outline=neon_green, fill=(0, 20, 0, 100))
    
    # Draw Inner Y
    draw.line([p_center, p_top], fill=neon_green, width=width)
    draw.line([p_center, p_bottom_right], fill=neon_green, width=width)
    draw.line([p_center, p_bottom_left], fill=neon_green, width=width)
    
    # Outer Lines
    draw.line([p_top, p_right], fill=neon_green, width=width)
    draw.line([p_right, p_bottom_right], fill=neon_green, width=width)
    draw.line([p_bottom_right, p_bottom], fill=neon_green, width=width)
    draw.line([p_bottom, p_bottom_left], fill=neon_green, width=width)
    draw.line([p_bottom_left, p_left], fill=neon_green, width=width)
    draw.line([p_left, p_top], fill=neon_green, width=width)
    
    # Floating Core
    r2 = 120
    core_box = [cx-r2, cy-r2, cx+r2, cy+r2]
    draw.ellipse(core_box, fill=core_green)
    
    # Save as PNG
    img.save("logo_vivid.png")
    
    # Generate Favicons (Web)
    icon_sizes_web = [(16,16), (32,32), (48,48), (64,64)]
    img.save("landing_page/favicon.ico", sizes=icon_sizes_web)
    
    # Generate App Icon (Installer/Windows) - Needs 256x256
    icon_sizes_app = [(16,16), (32,32), (48,48), (64,64), (128,128), (256,256)]
    img.save("app_icon.ico", sizes=icon_sizes_app)
    print("Updated app_icon.ico (Root) and favicons")
    
    img.resize((192, 192), Image.Resampling.LANCZOS).save("landing_page/apple-touch-icon.png")
    img.resize((32, 32), Image.Resampling.LANCZOS).save("landing_page/favicon-32x32.png")
    img.resize((16, 16), Image.Resampling.LANCZOS).save("landing_page/favicon-16x16.png")
    
    print("Generated Icons from Vivid Design")

if __name__ == "__main__":
    draw_vivid_icon()
