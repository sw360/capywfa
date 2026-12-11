# SPDX-FileCopyrightText: 2019-2025 Siemens
# SPDX-FileCopyrightText: 2019-2025 Siemens Healthineers
#
# SPDX-License-Identifier: MIT

from capywfa.verify_sources import (verify_sources, split_verifiers, compare_trees,
                                    compare_files, unpack, _limit_diff_output,
                                    load_verified_sources)
from capywfa.cdx_support import set_cdx, get_cdx, remove_cdx
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model import ExternalReference, ExternalReferenceType, HashType, HashAlgorithm, XsUri
from capycli.common.capycli_bom_support import CaPyCliBom
from packageurl import PackageURL
import vcr
import os
import shutil
import tarfile
import pytest

SHA1 = "f8ed764424ee04dac8298bdc1feed2e356f3d2cd"
FIXTURES = "test/fixtures"


def vcr_test(fixture):
    return vcr.use_cassette(
        "test/fixtures/vcr/verify_sources_" + fixture,
        filter_headers=["Authorization", "User-Agent"]
        )


def create_test_bom():
    bom = Bom(components=[Component(
        name="efibootguard", type=ComponentType.LIBRARY,
        version="0.13+cip.debian", purl=PackageURL(
            "deb", "debian", "efibootguard",
            "0.13+cip.debian", {"arch": "source"}))])
    set_cdx(bom.components[0], "Sw360Id", "123")
    return bom


def add_test_bom_ext_ref(bom):
    """Spec-compliant relative path, no `file:` scheme."""
    bom.components[0].external_references.add(ExternalReference(
        type=ExternalReferenceType.DISTRIBUTION,
        comment=CaPyCliBom.SOURCE_FILE_COMMENT,
        url=XsUri(f"sources/{SHA1}/efibootguard-0.13.zip")
        )
    )


def add_test_bom_ext_ref_file_uri(bom):
    """Spec-compliant URL using the `file:///` scheme."""
    bom.components[0].external_references.add(ExternalReference(
        type=ExternalReferenceType.DISTRIBUTION,
        comment=CaPyCliBom.SOURCE_FILE_COMMENT,
        url=XsUri(f"file:///sources/{SHA1}/efibootguard-0.13.zip")
        )
    )


@pytest.fixture(autouse=True)
def no_proxy():
    os.environ['NO_PROXY'] = 'example.com'
    os.environ['no_proxy'] = 'example.com'


@pytest.fixture()
def verify():
    if os.path.exists("verify"):
        if len(os.listdir("verify")) != 0:
            assert False, "Test aborted, verify directory exists!"
    else:
        os.mkdir("verify")

    yield "verify"

    shutil.rmtree("verify")


def test_split_verifiers():
    assert split_verifiers(["foo@bar.com alice@example.com", "carol@x.org"]) == [
        "foo@bar.com", "alice@example.com", "carol@x.org"]
    assert split_verifiers([]) == []


def test_compare_trees_symlink_loop(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    for d in (a, b):
        d.mkdir()
        (d / "loop").symlink_to(".")
    assert list(compare_trees(str(a), str(b))) == []
    (b / "loop").unlink()
    (b / "loop").mkdir()
    assert list(compare_trees(str(a), str(b))) == [f"Symlinks {a / 'loop'} and {b / 'loop'} differ"]


def test_compare_trees(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    (a / "same.c").write_text("int x;\n")
    (b / "same.c").write_text("int x;\n")
    assert list(compare_trees(str(a), str(b))) == []

    (a / "changed.c").write_text("int x;\n")
    (b / "changed.c").write_text("int y;\n")
    st = os.stat(a / "changed.c")
    os.utime(b / "changed.c", ns=(st.st_atime_ns, st.st_mtime_ns))
    (a / "only_a.c").write_text("")
    (a / ".git").mkdir()
    (a / "logo.bin").write_bytes(b"\0\1")
    (b / "logo.bin").write_bytes(b"\0\2")
    out = "\n".join(compare_trees(str(a), str(b)))
    assert "-int x;" in out and "+int y;" in out
    assert f"Only in {a}: only_a.c" in out
    assert f"Binary files {a / 'logo.bin'} and {b / 'logo.bin'} differ" in out
    assert f"Only in {a}: .git" in out


def test_unpack_tar_rejects_escape(tmp_path):
    archive = tmp_path / "evil.tar"
    with tarfile.open(archive, "w") as tf:
        tf.addfile(tarfile.TarInfo("../escape.txt"))
    dst = tmp_path / "dst"
    dst.mkdir()
    with pytest.raises(tarfile.FilterError):
        unpack(str(archive), str(dst))
    assert not (tmp_path / "escape.txt").exists()


def test_compare_files_too_big(tmp_path, monkeypatch):
    monkeypatch.setattr("capywfa.verify_sources.MAX_DIFF_SIZE", 4)
    (tmp_path / "a.c").write_text("int x;\n")
    (tmp_path / "b.c").write_text("int y;\n")
    out = "\n".join(compare_files(str(tmp_path / "a.c"), str(tmp_path / "b.c")))
    assert out == f"Files {tmp_path / 'a.c'} and {tmp_path / 'b.c'} differ (too big to diff)"


def test_limit_diff_output():
    assert _limit_diff_output(iter(["one", "two", "three", "four"]), 2) == [
        "one", "two", "... (2 more lines omitted)"]


def test_limit_diff_output_disabled():
    def diffs():
        yield "one"
        raise AssertionError("diff generation should stop after first line")

    assert _limit_diff_output(diffs(), 0) == [
        "... (diff output disabled; set --max-diff-lines above 0 to show)"]
    assert _limit_diff_output(iter([]), 0) == []


def test_limit_diff_output_rejects_negative_limit():
    with pytest.raises(ValueError, match="max_lines must be non-negative"):
        _limit_diff_output(iter(["one"]), -1)


@vcr_test("base.yaml")
def test_verify_sources_no_sw360id(capsys):
    bom = create_test_bom()
    remove_cdx(bom.components[0], "Sw360Id")
    bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [], pkg_dir="pkgs")
    captured = capsys.readouterr()
    assert "no sw360id in BOM" in captured.out


def test_verify_sources_verified_attachment(capsys, tmp_path):
    """Unencoded '+' in purl and sha1 match BOM item and attachment without any local source."""
    verified = tmp_path / "verified.toml"
    verified.write_text(f"""
[[attachment]]
purl = "pkg:deb/debian/efibootguard@0.13+cip.debian?arch=source"
filename = "efibootguard-0.13.zip"
sha1 = "{SHA1}"
comment = "checked by hand"
""")
    bom = create_test_bom()
    with vcr_test("base.yaml") as cassette:
        bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [],
                             verified_sources=load_verified_sources(str(verified)))
        assert cassette.play_count == 3
    assert get_cdx(bom.components[0], "Sw360SourceFileCheck") == "passed"
    assert "manually verified" in capsys.readouterr().out


@pytest.mark.parametrize("content", [
    '[[attachments]]\npurl = "pkg:deb/debian/x@1"\nsha1 = "a"\n',
    '[attachment]\npurl = "pkg:deb/debian/x@1"\nsha1 = "a"\n',
    '[[attachment]]\nsha1 = "a"\n',
    '[[attachment]]\npurl = 1\nsha1 = "a"\n',
])
def test_load_verified_sources_invalid(tmp_path, content):
    verified = tmp_path / "verified.toml"
    verified.write_text(content)
    with pytest.raises(ValueError):
        load_verified_sources(str(verified))


@pytest.mark.parametrize("sha1s, listed, expected", [
    (["a", "b"], ["a", "b"], "passed"),
    (["a", "b"], ["a"], "multiple-sources"),
    (["a"], ["b"], "failed"),
    ([], ["a"], "multiple-sources"),
])
def test_verify_sources_verified_attachment_per_sha1(tmp_path, monkeypatch,
                                                     sha1s, listed, expected):
    """Every source attachment must be listed by sha1; a changed attachment isn't verified."""
    class FakeSW360:
        def __init__(self, *args, **kwargs):
            pass

        def login_api(self):
            pass

        def get_release(self, _):
            return {"_embedded": {"sw360:attachments": [
                {"attachmentType": "SOURCE", "_links": {"self": {"href": f"attachments/{i}"}}}
                for i in range(len(sha1s))]}}

        def get_attachment_by_url(self, href):
            sha1 = sha1s[int(href.rsplit("/", 1)[-1])]
            return {"filename": f"{sha1}.zip", "checkStatus": "NEW", "sha1": sha1,
                    "_links": {"self": {"href": href}}}

        def get_id_from_href(self, href):
            return href.rsplit("/", 1)[-1]

    monkeypatch.setattr("capywfa.verify_sources.SW360", FakeSW360)
    verified = tmp_path / "verified.toml"
    verified.write_text("".join(
        f'[[attachment]]\npurl = "pkg:deb/debian/efibootguard@0.13+cip.debian?arch=source"\n'
        f'sha1 = "{sha1}"\n' for sha1 in listed))
    bom = create_test_bom()
    verify_sources(bom, "https://sw360.example.com", "mytoken", [],
                   verified_sources=load_verified_sources(str(verified)))
    assert get_cdx(bom.components[0], "Sw360SourceFileCheck") == expected


@vcr_test("base.yaml")
def test_verify_sources_no_source(capsys):
    bom = create_test_bom()
    bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [], pkg_dir="pkgs")
    captured = capsys.readouterr()
    assert "no local sources" in captured.out


def test_verify_sources_accepted_by_untrusted_verifier(capsys, monkeypatch):
    class FakeSW360:
        def __init__(self, *args, **kwargs):
            pass

        def login_api(self):
            pass

        def get_release(self, _):
            return {"_embedded": {"sw360:attachments": [
                {"attachmentType": "SOURCE", "_links": {"self": {"href": "attachments/1"}}}]}}

        def get_attachment_by_url(self, href):
            return {"filename": "x.zip", "checkStatus": "ACCEPTED", "checkedBy": "a@example.com",
                    "sha1": "0", "_links": {"self": {"href": href}}}

        def get_id_from_href(self, href):
            return href.rsplit("/", 1)[-1]

    monkeypatch.setattr("capywfa.verify_sources.SW360", FakeSW360)
    verify_sources(create_test_bom(), "https://sw360.example.com", "mytoken", ["b@example.com"])
    out = capsys.readouterr().out
    assert "accepted by a@example.com - not a trusted verifier" in out
    assert "WARNING" not in out


def test_verify_sources_extract_match(capsys, verify):
    """Extract-and-diff using the file:/// URL form; resolved via pkg_dir."""
    bom = create_test_bom()
    add_test_bom_ext_ref_file_uri(bom)
    # sources will be downloaded and unpacked as BOM doesn't specify hash

    # force it to not accept attachment (will break in 54 yrs ;) )
    os.environ["DAYS_BEFORE_SRC_ACCEPT"] = "20000"
    with vcr_test("base.yaml") as cassette:
        bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [],
                             pkg_dir=FIXTURES)
        assert cassette.play_count == 4

    assert get_cdx(bom.components[0], "Sw360SourceFileCheck") == "passed"
    captured = capsys.readouterr()
    assert "efibootguard-0.13.zip identical to efibootguard-0.13.zip" in captured.out
    assert "checkStatus set to ACCEPTED" not in captured.out

    set_cdx(bom.components[0], "Sw360SourceFileCheck", "failed")

    # now let it accept attachment
    del os.environ["DAYS_BEFORE_SRC_ACCEPT"]
    with vcr_test("base.yaml") as cassette:
        bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [],
                             pkg_dir=FIXTURES)
        assert cassette.play_count == 5

    assert get_cdx(bom.components[0], "Sw360SourceFileCheck") == "passed"
    captured = capsys.readouterr()
    assert "efibootguard-0.13.zip identical to efibootguard-0.13.zip" in captured.out
    assert "checkStatus set to ACCEPTED" in captured.out


def test_verify_sources_sha1_match(capsys, verify):
    bom = create_test_bom()
    add_test_bom_ext_ref(bom)
    bom.components[0].external_references[0].hashes.add(HashType(
        alg=HashAlgorithm.SHA_1,
        content=SHA1
        )
    )

    # force it to not accept attachment (will break in 54 yrs ;) )
    os.environ["DAYS_BEFORE_SRC_ACCEPT"] = "20000"
    with vcr_test("base.yaml") as cassette:
        bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [], FIXTURES)
        assert cassette.play_count == 3
    assert get_cdx(bom.components[0], "Sw360SourceFileCheck") == "passed"
    captured = capsys.readouterr()
    assert "Hash match" in captured.out
    assert "checkStatus set to ACCEPTED" not in captured.out

    set_cdx(bom.components[0], "Sw360SourceFileCheck", "failed")

    # now let it accept attachment
    del os.environ["DAYS_BEFORE_SRC_ACCEPT"]
    with vcr_test("base.yaml") as cassette:
        bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [], FIXTURES)
        assert cassette.play_count == 4
    assert get_cdx(bom.components[0], "Sw360SourceFileCheck") == "passed"
    captured = capsys.readouterr()
    assert "Hash match" in captured.out
    assert "checkStatus set to ACCEPTED" in captured.out


def test_verify_sources_set_accepted_disabled(capsys, verify):
    bom = create_test_bom()
    add_test_bom_ext_ref(bom)
    bom.components[0].external_references[0].hashes.add(HashType(
        alg=HashAlgorithm.SHA_1,
        content=SHA1
        )
    )

    with vcr_test("base.yaml") as cassette:
        bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [],
                             sbom_dir=FIXTURES, set_accepted=False)
        assert cassette.play_count == 3
    assert get_cdx(bom.components[0], "Sw360SourceFileCheck") == "passed"
    captured = capsys.readouterr()
    assert "checkStatus update disabled" in captured.out
    assert "checkStatus set to ACCEPTED" not in captured.out


@vcr_test("download_failed.yaml")
def test_verify_sources_sw360_download_failed(capsys, verify):
    bom = create_test_bom()
    add_test_bom_ext_ref(bom)

    bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [], pkg_dir=FIXTURES)
    captured = capsys.readouterr()
    assert "ERROR during SW360 download" in captured.out


@vcr_test("base.yaml")
def test_verify_sources_debian_download_missing(capsys, verify):
    bom = create_test_bom()
    add_test_bom_ext_ref(bom)

    # use an invalid pkg directory to simulate missing file...
    bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [], pkg_dir=".")
    captured = capsys.readouterr()
    assert get_cdx(bom.components[0], "Sw360SourceFileCheck") == "failed"
    assert "local source" in captured.out and "missing" in captured.out


@vcr_test("base.yaml")
def test_verify_sources_debian_download_failed(capsys, verify):
    bom = create_test_bom()
    set_cdx(bom.components[0], "SourceFileDownload", "failed")
    add_test_bom_ext_ref(bom)

    # use an invalid pkg directory to simulate missing file...
    bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [], pkg_dir=".")
    captured = capsys.readouterr()
    assert get_cdx(bom.components[0], "Sw360SourceFileCheck") == "failed"
    assert "Skipping efibootguard 0.13+cip.debian - Debian download failed" in captured.out


@vcr_test("base.yaml")
def test_verify_sources_spec_compliant_pkg_dir_fallback(capsys, verify):
    """file:/// URL resolved via pkg_dir when sbom_dir doesn't contain the file.
    No SHA-1 on the BOM ext ref forces the extract-and-diff path.
    """
    bom = create_test_bom()
    # No hash so we bypass the hash-match fast path
    bom.components[0].external_references.add(ExternalReference(
        type=ExternalReferenceType.DISTRIBUTION,
        comment=CaPyCliBom.SOURCE_FILE_COMMENT,
        url=XsUri(f"file:///sources/{SHA1}/efibootguard-0.13.zip"),
    ))

    bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [],
                         pkg_dir=FIXTURES, sbom_dir="/nonexistent")
    captured = capsys.readouterr()
    assert get_cdx(bom.components[0], "Sw360SourceFileCheck") == "passed"
    assert "efibootguard-0.13.zip identical to efibootguard-0.13.zip" in captured.out


@vcr_test("base.yaml")
def test_verify_sources_spec_compliant_not_found(capsys, verify):
    """file:/// URL where file is absent from both sbom_dir and pkg_dir.
    No SHA-1 on the BOM ext ref forces the extract-and-diff path where the
    file-resolution failure is detected.
    """
    bom = create_test_bom()
    # No hash so we bypass the hash-match fast path
    bom.components[0].external_references.add(ExternalReference(
        type=ExternalReferenceType.DISTRIBUTION,
        comment=CaPyCliBom.SOURCE_FILE_COMMENT,
        url=XsUri(f"file:///sources/{SHA1}/efibootguard-0.13.zip"),
    ))

    bom = verify_sources(bom, "https://sw360.example.com", "mytoken", [],
                         pkg_dir="/nonexistent", sbom_dir="/nonexistent")
    captured = capsys.readouterr()
    assert get_cdx(bom.components[0], "Sw360SourceFileCheck") == "failed"
    assert "local source" in captured.out and "missing" in captured.out


def test_verify_sources_unsafe_attachment_filename(capsys, verify, monkeypatch):
    attachment = {"filename": "../../evil.zip", "checkStatus": "NEW", "sha1": "0",
                  "_links": {"self": {"href": "attachments/1"}}}

    class FakeSW360:
        def __init__(self, *args, **kwargs):
            pass

        def login_api(self):
            pass

        def get_release(self, _):
            return {"_embedded": {"sw360:attachments": [
                {"attachmentType": "SOURCE", "_links": {"self": {"href": "attachments/1"}}}]}}

        def get_attachment_by_url(self, _):
            return attachment

        def get_id_from_href(self, _):
            return "1"

        def download_attachment(self, *_):
            raise AssertionError("download attempted")

    monkeypatch.setattr("capywfa.verify_sources.SW360", FakeSW360)
    bom = create_test_bom()
    add_test_bom_ext_ref(bom)
    verify_sources(bom, "https://sw360.example.com", "mytoken", [], pkg_dir=FIXTURES)
    assert "unsafe attachment filename" in capsys.readouterr().out
