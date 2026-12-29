from io import BytesIO

import pytest

from fastapi import HTTPException, UploadFile

from app.api.uploads import (read_manifest_upload,MAX_MANIFEST_BYTES)


def test_valid_manifest():

    content = b"requests==2.31.0"

    file = UploadFile(filename="requirements.txt",file=BytesIO(content))

    filename, result = read_manifest_upload(file)

    assert filename == "requirements.txt"
    assert result == content


@pytest.mark.parametrize(
    "filename, content, expected_status",
    [
        ("requirements.csv", b"requests==2.31.0", 400),
        ("requirements.txt", b"", 422),
        ("requirements.txt", b"   ", 422),
        ("requirements.txt", b"\xff\xfe", 422),
        ("requirements.txt", b"\x00", 422),
        ("requirements.txt",b"a" * (MAX_MANIFEST_BYTES + 1),413)
    ]
)
def test_invalid_manifest(filename,content,expected_status):
    file = UploadFile(filename=filename,file=BytesIO(content))

    with pytest.raises(HTTPException) as exc:
        read_manifest_upload(file)

    assert exc.value.status_code == expected_status