"""Safety checks for an uploaded log file, done BEFORE anything is stored."""
import os


def validate_upload(filename, raw, allowed_extensions, max_bytes, max_lines):
    """Check an uploaded file.

    filename = the already-cleaned file name
    raw      = the file content as bytes

    Returns (text, None) when the file is acceptable,
    or (None, message) explaining why it was rejected.
    """
    if not filename:
        return None, "Please choose a file to upload."

    extension = os.path.splitext(filename.lower())[1]
    if extension not in allowed_extensions:
        return None, "Only .log and .txt files are allowed."

    if len(raw) == 0:
        return None, "The file is empty."

    if len(raw) > max_bytes:
        return None, "The file is too large (maximum {} MB).".format(max_bytes // (1024 * 1024))

    try:
        text = raw.decode("utf-8-sig")          # utf-8-sig also removes the Windows Notepad BOM
    except UnicodeDecodeError:
        return None, "The file is not valid UTF-8 text."

    if "\x00" in text:
        return None, "The file contains binary data."

    if text.count("\n") + 1 > max_lines:
        return None, "The file has too many lines (maximum {}).".format(max_lines)

    return text, None
