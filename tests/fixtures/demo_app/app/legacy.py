"""Old thumbnail code: nothing calls this any more."""
from PIL import Image


def make_thumbnail(path: str) -> None:
    img = Image.open(path)
    img.thumbnail((128, 128))
    img.save(path + ".thumb.png")
