from PIL import Image
import os

def generate_assets():
    # Source icon
    source_path = "app_icon.ico"
    output_dir = "MSIX_Source/Assets"
    
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)

    # MSIX required sizes
    # Square44x44Logo.png
    # Square150x150Logo.png
    # StoreLogo.png (50x50)
    
    sizes = {
        "Square44x44Logo.png": (44, 44),
        "Square150x150Logo.png": (150, 150),
        "StoreLogo.png": (50, 50)
    }

    try:
        img = Image.open(source_path)
        # Convert P mode to RGBA if necessary
        if img.mode != 'RGBA':
            img = img.convert('RGBA')
            
        for filename, size in sizes.items():
            resized_img = img.resize(size, Image.Resampling.LANCZOS)
            save_path = os.path.join(output_dir, filename)
            resized_img.save(save_path, "PNG")
            print(f"Generated: {save_path}")
            
    except Exception as e:
        print(f"Error generating assets: {e}")

if __name__ == "__main__":
    generate_assets()
