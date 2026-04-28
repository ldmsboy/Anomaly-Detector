from PIL import Image, ImageDraw, ImageFilter

def draw_cyber_cube():
    # Canvas size
    size = 1024
    bg_color = (0, 0, 0)
    neon_green = (41, 253, 83) # #29fd53
    dark_green = (20, 100, 40)
    
    img = Image.new('RGBA', (size, size), bg_color)
    draw = ImageDraw.Draw(img)
    
    # Coordinates for an isometric-ish cube centered
    # Center (cx, cy)
    cx, cy = size // 2, size // 2
    r = 300 # radius/size
    
    # Vertices
    # Top Face
    p1 = (cx, cy - r)         # Top
    p2 = (cx + r * 0.866, cy - r * 0.5) # Top Right
    p3 = (cx, cy)             # Center
    p4 = (cx - r * 0.866, cy - r * 0.5) # Top Left
    
    # Bottom vertices
    p5 = (cx + r * 0.866, cy + r * 0.5) # Bottom Right
    p6 = (cx, cy + r)         # Bottom
    p7 = (cx - r * 0.866, cy + r * 0.5) # Bottom Left
    
    # Draw Faces (with slight transparency for glass effect)
    
    # Top Face
    draw.polygon([p1, p2, p3, p4], fill=(0, 50, 20, 255), outline=neon_green)
    
    # Right Face
    draw.polygon([p3, p2, p5, p6], fill=(0, 40, 15, 255), outline=neon_green)
    
    # Left Face
    draw.polygon([p3, p4, p7, p6], fill=(0, 30, 10, 255), outline=neon_green)
    
    # Add a Glow Effect
    # We'll duplicate the outlines and blur them
    glow = Image.new('RGBA', (size, size), (0,0,0,0))
    glow_draw = ImageDraw.Draw(glow)
    
    line_width = 15
    for points in [[p1, p2, p3, p4], [p3, p2, p5, p6], [p3, p4, p7, p6]]:
        # Close the loop
        pts = points + [points[0]]
        glow_draw.line(pts, fill=neon_green, width=line_width)
        
    # Blur the glow
    glow = glow.filter(ImageFilter.GaussianBlur(30))
    
    # Composite
    final = Image.alpha_composite(img, glow)
    
    # Re-draw crisp lines on top
    final_draw = ImageDraw.Draw(final)
    line_width_crisp = 5
    for points in [[p1, p2, p3, p4], [p3, p2, p5, p6], [p3, p4, p7, p6]]:
        pts = points + [points[0]]
        final_draw.line(pts, fill=neon_green, width=line_width_crisp)
        
    final.save("logo.png")
    print("Generated logo.png (Cyber Cube)")

if __name__ == "__main__":
    draw_cyber_cube()
