"""Sanity tests against the real firmware archive.

These tests verify that the synthetic model in synthetic.py matches the
behaviour of the tool on actual .atk files from the archive.

Skipped automatically when the archive directory is missing
(override with T90_FIRMWARE_DIR).
"""

import glob
import os

import pytest

import t90_fw_tool as tool
from conftest import FIRMWARE_DIR

pytestmark = pytest.mark.archive


def _archive_files(pattern="*.atk"):
    return sorted(glob.glob(os.path.join(FIRMWARE_DIR, pattern)))


def _load(path):
    data = open(path, "rb").read()
    return data, tool.xor_decrypt(data[13:])


def atk_names():
    return [os.path.basename(p) for p in _archive_files()]





@pytest.mark.parametrize("name", atk_names() or ["<empty>"])
def test_header_parses(name):
    data, _ = _load(os.path.join(FIRMWARE_DIR, name))
    header = tool.parse_atk_header(data)
    assert header["dev_type"] == 0x0208
    assert len(data) == 13 + header["bin_size"]


def _code_version(payload):
    """The single firmware version decoded from the code self-check."""
    checks = tool.find_firmware_version(payload)
    assert checks, "no version self-check found in payload"
    version_ints = {imm for _, imm in checks}
    assert len(version_ints) == 1
    return tool.format_version(version_ints.pop())


def _effective_version(name, payload):
    """Version of an archive file: the filename when it encodes one,
    otherwise the version decoded from the code.

    The archive holds canonically-named files, but a stray copy can carry
    a bare name (e.g. 't90.atk' for a v1.1.6 image); fall back to the
    code-decoded version so those are judged by their actual contents.
    """
    version = tool.parse_version_from_filename(name)
    if version is not None:
        return version
    return _code_version(payload)


@pytest.mark.parametrize("name", atk_names() or ["<empty>"])
def test_version_decoded_from_code_matches_filename(name):
    path = os.path.join(FIRMWARE_DIR, name)
    _, payload = _load(path)
    version = _code_version(payload)
    filename_version = tool.parse_version_from_filename(name)
    if filename_version is not None:
        # The name encodes a version: it must agree with the code.
        assert version == filename_version


@pytest.mark.parametrize("name", atk_names() or ["<empty>"])
def test_patch_status_matches_filename(name):
    path = os.path.join(FIRMWARE_DIR, name)
    _, payload = _load(path)

    if "_nolie" in name:
        assert tool.find_function_location(
            payload, instruction=tool.THUMB_NOP
        ) is not None, f"{name}: expected nolie patched"
    else:
        assert tool.find_function_location(
            payload, instruction=None
        ) is not None, f"{name}: expected stock nolie"

    if "_nologo" in name:
        assert tool.find_logo_anim_patch(payload) is not None, name
    else:
        assert tool.find_logo_anim(payload) is not None, name

    if "_fastlcd" in name:
        # Presence only: the filename cannot encode a custom --fastlcd
        # tune, and the stamp only marks presence too.
        waits = tool.read_lcd_waits(payload)
        assert waits is not None, name
        assert [v for _, v in waits] != list(tool.LCD_WAIT_ORIG), name
    else:
        waits = tool.find_lcd_waits(payload, patched=False)
        assert waits is not None, name
        assert [v for _, v in waits] == list(tool.LCD_WAIT_ORIG)

    # fastpd: v1.1.6 stock carries the pre-wait counter, patched files
    # carry the shortened one; v1.1.4/v1.1.5 have no counter (absent).
    # The version is resolved from the name when it encodes one, else
    # from the code, so a bare-named copy of v1.1.6 is judged correctly.
    pd_state, _ = tool.find_pd_prewait(payload)
    version = _effective_version(name, payload)
    if "_fastpd" in name:
        assert pd_state == "patched", f"{name}: expected fastpd patched"
    elif version == "1.1.6":
        assert pd_state == "stock", f"{name}: expected stock fastpd"
    else:
        assert pd_state == "absent", f"{name}: expected no PD counter"

    # fastsettle: "_fastsettle" in a name means the patch is present -
    # default tune ("patched") or a custom --fastsettle tune ("custom";
    # filenames cannot encode values, the stamp only marks presence).
    st_state, _ = tool.find_pd_settle(payload)
    if "_fastsettle" in name:
        assert st_state in ("patched", "custom"), \
            f"{name}: expected fastsettle patched"
    else:
        assert st_state == "stock", f"{name}: expected stock fastsettle"

    # earlykey: filenames ending in _earlykey carry the patch; the rest
    # (including fastlcd+earlykey combos) must detect through redirects.
    ek, cave_off, _, _ = tool.find_earlykey(payload)
    if "_earlykey" in name:
        assert ek == "patched", f"{name}: expected earlykey patched"
        assert cave_off == tool.EARLYKEY_CAVE_ADDR - 0x08005000, name
    else:
        assert ek == "clean", f"{name}: expected earlykey clean, got {ek}"


@pytest.mark.parametrize("name", atk_names() or ["<empty>"])
def test_info_exits_zero(name):
    import sys

    old = sys.argv
    try:
        sys.argv = ["t90_fw_tool.py", "info",
                    os.path.join(FIRMWARE_DIR, name)]
        assert tool.main() == 0
    finally:
        sys.argv = old


def test_stock_files_are_unpatched():
    # A "stock" file is one named with no patch suffix. A bare name
    # ('t90.atk') has no '_' at all, so it qualifies too; judge it by
    # its actual contents, not the name.
    stock = [n for n in atk_names()
             if n.endswith(".atk") and "_" not in n.replace(".atk", "")]
    assert stock, "no stock firmware files in archive"
    for name in stock:
        _, payload = _load(os.path.join(FIRMWARE_DIR, name))
        assert tool.find_function_location(
            payload, instruction=tool.THUMB_NOP
        ) is None, name


def test_archive_files_exist():
    assert atk_names(), f"no .atk files in {FIRMWARE_DIR}"


@pytest.mark.parametrize("name", atk_names() or ["<empty>"])
def test_ver_info_anchor_stable(name):
    # The Ver Info format string sits at a version-dependent offset with
    # exactly one ADR reference.  Files predate stamping (letters None)
    # unless already patched with this tool, in which case the letters
    # must match the patch set in the file name.
    _, payload = _load(os.path.join(FIRMWARE_DIR, name))
    # The Ver Info offset is version-dependent; resolve the version from
    # the name when it encodes one, else from the code, so a bare-named
    # copy (e.g. 't90.atk' for v1.1.6) is judged by its contents.
    version = _effective_version(name, payload)
    if version == "1.1.4":
        expected_off = 0x10DC8
    elif version == "1.1.5":
        expected_off = 0x10DE0
    else:
        expected_off = 0x11814
    off = tool.find_ver_info(payload)
    assert off == expected_off, name
    letters = tool.ver_info_letters(payload, off)
    expected = "".join(
        letter if f"_{patch}" in name else "-"
        for patch, letter in tool.VER_INFO_LETTERS
    )
    # Legacy stamps (older tool versions) lack the trailing letter(s).
    assert letters in (None, expected, expected[:3], expected[:4],
                       expected[:5]), (name, letters)