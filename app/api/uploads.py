from fastapi import HTTPException, UploadFile

MAX_MANIFEST_BYTES = 256 * 1024

def read_manifest_upload(file: UploadFile) -> tuple[str, bytes]:

    filename = (file.filename or "").replace("\\", "/")
    filename = filename.rsplit("/", 1)[-1]

    if (
        not filename
        or len(filename) > 255
        or any(ord(char) < 32 for char in filename)
    ):

        raise HTTPException(status_code=400,detail="Invalid manifest filename")

    if not filename.lower().endswith(".txt"):
        raise HTTPException(status_code=400,detail="Only .txt manifests are supported")

    content = file.file.read(MAX_MANIFEST_BYTES + 1)

    if len(content) > MAX_MANIFEST_BYTES:
        raise HTTPException(status_code=413,detail="Manifest exceeds the maximum allowed size")

    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(status_code=422,detail="Manifest must use UTF-8 encoding")

    if not text.strip():
        raise HTTPException(status_code=422,detail="Manifest is empty")

    if "\x00" in text:
        raise HTTPException(status_code=422,detail="Manifest contains invalid characters")

    return filename, content