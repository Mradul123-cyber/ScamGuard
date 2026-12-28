from PIL import Image, ImageDraw

img = Image.new("RGB", (600, 400), color=(10, 10, 30))
draw = ImageDraw.Draw(img)

lines = [
    ("WITHDRAWAL SUCCESSFUL", (255, 215, 0)),
    ("$5,847.00 credited to your account", (255, 255, 255)),
    ("", None),
    ("Earn 10% DAILY - Guaranteed Returns", (0, 255, 128)),
    ("Passive income from home!", (200, 200, 200)),
    ("", None),
    ("Use referral code: EARN2025", (255, 100, 100)),
    ("Join now - Limited spots available!", (255, 200, 0)),
    ("Telegram: @ExampleOnly", (100, 200, 255)),
]

y = 40
for text, color in lines:
    if not text:
        y += 18
        continue
    draw.text((30, y), text, fill=color)
    y += 36

for i in range(12):
    draw.rectangle([i, i, 599 - i, 399 - i], outline=(5, 5, 5))

img.save("test_scam_image.png")
print("Saved test_scam_image.png")
