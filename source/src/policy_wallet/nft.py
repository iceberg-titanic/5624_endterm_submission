"""NFT mint content: the owner's image, re-encoded small enough to live on-chain, and the token URI around it.

Everything here is local (Pillow). The result becomes PUBLIC and PERMANENT once minted: anyone can read a token's
URI from the chain. Re-encoding drops every metadata block of the original file (EXIF, including GPS position,
camera serial and capture time; PNG text chunks; ICC profiles), so only the pixels are published.

The token URI is `data:application/json;base64,<JSON>` with the image inside as `data:image/...;base64,...`.
It must fit one IcebergNFT data contract (contracts/src/IcebergNFT.sol MAX_URI_BYTES), so the image is shrunk
(smaller side length, then lower JPEG quality) until it does.
"""

# TUNABLE PARAMETERS
MAX_URI_BYTES = 24_000                      # IcebergNFT.MAX_URI_BYTES (one data contract)
MAX_INPUT_BYTES = 5_000_000                 # largest image file accepted from the UI
MAX_INPUT_PIXELS = 40_000_000               # decompression-bomb guard (width x height of the original)
INPUT_FORMATS = frozenset({"PNG", "JPEG", "GIF", "WEBP"})
SIDES = (512, 384, 320, 256, 192, 160, 128, 96, 64)   # longest side tried, largest first
JPEG_QUALITIES = (85, 75, 65, 55, 45)       # tried at each side length after PNG
MAX_NAME_CHARS = 100
MAX_DESCRIPTION_CHARS = 500
COLLECTION_NAME = "Iceberg"                 # IcebergNFT constructor name / symbol
COLLECTION_SYMBOL = "ICE"
DEFAULT_MAX_MINTS_PER_DAY = 5               # a new collection's daily mint cap; the owner changes it on-chain

import base64
import hashlib
import io
import json
from dataclasses import dataclass


class NftContentError(ValueError):
    """The image or text cannot be minted; the message is shown to the user."""


@dataclass(frozen=True)
class NftImage:
    data: bytes          # the re-encoded image that will be published
    mime: str            # image/png | image/jpeg
    width: int
    height: int
    source_width: int
    source_height: int
    source_format: str
    first_frame_only: bool

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def describe(self) -> str:
        shrunk = (self.width, self.height) != (self.source_width, self.source_height)
        return (f"{self.width}x{self.height} {self.mime.split('/')[1].upper()}, {len(self.data):,} bytes"
                + (f" (shrunk from {self.source_width}x{self.source_height} {self.source_format})" if shrunk else "")
                + ("; first frame only" if self.first_frame_only else ""))


def clean_text(value: object, what: str, limit: int, *, required: bool) -> str:
    text = " ".join(str(value or "").split())
    if required and not text:
        raise NftContentError(f"the NFT needs a {what}")
    if len(text) > limit:
        raise NftContentError(f"the NFT {what} is longer than {limit} characters")
    if any(not ch.isprintable() for ch in text):
        raise NftContentError(f"the NFT {what} has control characters")
    return text


def _open(raw: bytes):
    from PIL import Image, ImageOps
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise NftContentError("attach an image to mint (PNG, JPEG, GIF or WebP)")
    if len(raw) > MAX_INPUT_BYTES:
        raise NftContentError(f"the image is larger than {MAX_INPUT_BYTES // 1_000_000} MB")
    Image.MAX_IMAGE_PIXELS = MAX_INPUT_PIXELS
    try:
        img = Image.open(io.BytesIO(bytes(raw)))
        fmt = img.format
        if fmt not in INPUT_FORMATS:
            raise NftContentError("the attachment is not a PNG, JPEG, GIF or WebP image")
        if img.width * img.height > MAX_INPUT_PIXELS:
            raise NftContentError("the image has too many pixels")
        frames = getattr(img, "n_frames", 1)
        img.seek(0)
        img.load()
        img = ImageOps.exif_transpose(img)      # keep the photo upright once its EXIF orientation is dropped
    except NftContentError:
        raise
    except Exception as e:  # noqa: BLE001 - Pillow raises many types for a damaged or hostile file
        raise NftContentError("the image cannot be read") from None
    return img, fmt, frames > 1


def _encode(img, side: int) -> list[tuple[str, bytes]]:
    """The candidate encodings of `img` scaled so its longest side is at most `side`, smallest-loss first."""
    from PIL import Image
    small = img.copy()
    small.thumbnail((side, side), Image.Resampling.LANCZOS)
    alpha = small.mode in ("RGBA", "LA") or (small.mode == "P" and "transparency" in small.info)
    png_src = small.convert("RGBA" if alpha else "RGB")
    out = []
    buf = io.BytesIO()
    png_src.save(buf, "PNG", optimize=True)            # no pnginfo / exif / icc arguments: nothing but pixels
    out.append(("image/png", buf.getvalue()))
    flat = png_src
    if alpha:                                           # JPEG has no transparency: flatten onto white
        flat = Image.new("RGB", png_src.size, (255, 255, 255))
        flat.paste(png_src, mask=png_src.getchannel("A"))
    for q in JPEG_QUALITIES:
        buf = io.BytesIO()
        flat.save(buf, "JPEG", quality=q, optimize=True)
        out.append(("image/jpeg", buf.getvalue()))
    return out


def token_uri(name: str, description: str, image: NftImage) -> bytes:
    meta = {"name": name, "description": description,
            "image": f"data:{image.mime};base64,{base64.b64encode(image.data).decode('ascii')}"}
    body = json.dumps(meta, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return b"data:application/json;base64," + base64.b64encode(body)


def build(raw_image: bytes, name: object, description: object) -> tuple[NftImage, bytes, str, str]:
    """(image, token URI bytes, name, description) for a mint. Deterministic for the same input."""
    name = clean_text(name, "name", MAX_NAME_CHARS, required=True)
    description = clean_text(description, "description", MAX_DESCRIPTION_CHARS, required=False)
    img, fmt, animated = _open(raw_image)
    longest = max(img.width, img.height)
    for side in sorted({min(s, longest) for s in SIDES}, reverse=True):
        for mime, data in _encode(img, side):
            w, h = _size(data)
            candidate = NftImage(data, mime, w, h, img.width, img.height, fmt, animated)
            uri = token_uri(name, description, candidate)
            if len(uri) <= MAX_URI_BYTES:
                return candidate, uri, name, description
    raise NftContentError("the image does not fit on-chain even at 64 px; shorten the description or use a "
                          "simpler image")


def _size(data: bytes) -> tuple[int, int]:
    from PIL import Image
    with Image.open(io.BytesIO(data)) as im:
        return im.width, im.height


def parse_token_uri(uri: bytes) -> dict:
    """The JSON inside a token URI built by token_uri."""
    prefix = b"data:application/json;base64,"
    if not isinstance(uri, bytes) or not uri.startswith(prefix):
        raise NftContentError("not an Iceberg token URI")
    try:
        return json.loads(base64.b64decode(uri[len(prefix):], validate=True))
    except ValueError:
        raise NftContentError("the token URI is not valid base64 JSON") from None


PNG_CHUNKS = {b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND"}          # pixels only: no tEXt/eXIf/iCCP/private chunks
JPEG_MARKERS = {0xE0, 0xDB, 0xC0, 0xC1, 0xC2, 0xC4, 0xDD}            # APP0 (JFIF), tables, frame; no APP1-15 / COM


def _only_pixels(data: bytes, mime: str) -> bool:
    """True if the encoded image carries nothing but what _encode writes: no metadata segment, no trailing bytes."""
    if mime == "image/png":
        i = 8
        while i + 12 <= len(data):
            n, kind = int.from_bytes(data[i:i + 4], "big"), data[i + 4:i + 8]
            if kind not in PNG_CHUNKS:
                return False
            i += 12 + n
            if kind == b"IEND":
                return i == len(data)
        return False
    i = 2                                               # after SOI
    while i + 4 <= len(data) and data[i] == 0xFF:
        marker, n = data[i + 1], int.from_bytes(data[i + 2:i + 4], "big")
        if marker == 0xDA:                              # start of scan: entropy data runs to the single EOI
            return data.find(bytes([0xFF, 0xD9]), i) == len(data) - 2
        if marker not in JPEG_MARKERS:
            return False
        i += 2 + n
    return False


def describe_uri(uri: bytes) -> dict:
    """What a token URI publishes, read back from the URI itself (the signer shows this, not what the caller says):
    {name, description, mime, width, height, image_bytes, image_sha256, image}. Strict: exactly the structure
    token_uri() builds, an image Pillow decodes with no metadata segment or trailing bytes, canonical JSON."""
    if not isinstance(uri, bytes) or not 0 < len(uri) <= MAX_URI_BYTES:
        raise NftContentError(f"the token URI must be 1 to {MAX_URI_BYTES} bytes")
    meta = parse_token_uri(uri)
    if not isinstance(meta, dict) or set(meta) != {"name", "description", "image"}:
        raise NftContentError("the token URI must hold exactly name, description and image")
    name = clean_text(meta["name"], "name", MAX_NAME_CHARS, required=True)
    description = clean_text(meta["description"], "description", MAX_DESCRIPTION_CHARS, required=False)
    image = meta["image"]
    mime = next((m for m in ("image/png", "image/jpeg") if isinstance(image, str)
                 and image.startswith(f"data:{m};base64,")), None)
    if mime is None:
        raise NftContentError("the NFT image must be a PNG or JPEG data URI")
    try:
        data = base64.b64decode(image.split(",", 1)[1], validate=True)
    except ValueError:
        raise NftContentError("the NFT image is not valid base64") from None
    try:
        from PIL import Image
        with Image.open(io.BytesIO(data)) as im:
            fmt, width, height = im.format, im.width, im.height
            im.verify()
    except Exception as e:  # noqa: BLE001
        raise NftContentError(f"the NFT image cannot be decoded ({type(e).__name__})") from None
    if f"image/{fmt.lower()}" != mime:
        raise NftContentError("the NFT image's bytes do not match its declared type")
    if not _only_pixels(data, mime):
        raise NftContentError("the NFT image carries metadata or extra bytes (it must be re-encoded by Iceberg)")
    canonical = NftImage(data, mime, width, height, width, height, fmt, False)
    if token_uri(name, description, canonical) != uri:
        raise NftContentError("the token URI is not in canonical form")
    return {"name": name, "description": description, "mime": mime, "width": width, "height": height,
            "image_bytes": len(data), "image_sha256": canonical.sha256, "image": data}
