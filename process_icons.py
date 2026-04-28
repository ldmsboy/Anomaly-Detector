from PIL import Image
import os

def convert_icon():
    # Load the generated image
    # Assuming the agent will move the generated image to a known path or I'll find it.
    # For now, I'll assume the input is 'logo.png' (I will rename the artifact to this)
    
    img_path = "logo.png"
    
    if not os.path.exists(img_path):
        print(f"Error: {img_path} not found.")
        return

    img = Image.open(img_path)
    
    # 1. Create Favicon.ico (Multi-size)
    # Windows/Browsers often like 16, 32, 48, 64, 128, 256
    icon_sizes = [(16,16), (32,32), (48,48), (64,64), (128,128), (256,256)]
    img.save("landing_page/favicon.ico", sizes=icon_sizes)
    print("Generated landing_page/favicon.ico")

    # 2. Create PNGs for Web (Apple Touch, etc)
    img.resize((192, 192), Image.Resampling.LANCZOS).save("landing_page/apple-touch-icon.png")
    img.resize((32, 32), Image.Resampling.LANCZOS).save("landing_page/favicon-32x32.png")
    img.resize((16, 16), Image.Resampling.LANCZOS).save("landing_page/favicon-16x16.png")
    print("Generated Web PNGs")

    # 3. Create app_icon.ico for the Desktop App (Overwriting the root one for Setup)
    # Inno Setup uses this
    img.save("app_icon.ico", sizes=icon_sizes)
    print("Updated root app_icon.ico for Installer")

if __name__ == "__main__":
    convert_icon()
