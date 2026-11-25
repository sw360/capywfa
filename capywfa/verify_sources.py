#!/usr/bin/python3

# SPDX-FileCopyrightText: 2019-2025 Siemens
# SPDX-FileCopyrightText: 2019-2025 Siemens Healthineers
# SPDX-FileContributor: Gernot Hillier <gernot.hillier@siemens.com>
#
# SPDX-License-Identifier: MIT
# See top-level LICENSE file for details.
#
# Verify uploaded sources in SW360 are identical to local ones.
#
# Note this is not protected against denial of service (huge archives).
# Use in virtual environments only (at your own risk).

import os
import difflib
import filecmp
import hashlib
import json
import shutil
import glob
import tomllib
import requests
import argparse
from datetime import datetime
from packageurl import PackageURL
from sw360 import SW360, SW360Error
from capywfa.cdx_support import get_cdx, set_cdx, resolve_local_source_url
from capycli.common.capycli_bom_support import CaPyCliBom, CycloneDxSupport
from capycli.common.map_result import MapResult

MAX_DIFF_SIZE = 1 << 20  # difflib gets too slow on bigger files
MAX_DIFF_LINES = 100


def unpack(archive, target_dir):
    # TODO: inspect content to avoid overwriting files outside target_dir
    if archive.endswith(".gem"):
        shutil.unpack_archive(archive, target_dir, "tar", filter="data")
        data_tar = os.path.join(target_dir, "data.tar.gz")
        all_tars = glob.glob(target_dir+"/*")
        data_target_dir = os.path.join(target_dir, "data")
        shutil.unpack_archive(data_tar, data_target_dir, filter="data")
        for tar in all_tars:
            os.remove(tar)
    elif archive.endswith(".zip"):
        shutil.unpack_archive(archive, target_dir)
    else:
        shutil.unpack_archive(archive, target_dir, filter="data")


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def is_binary(path):
    # same heuristic as git: NUL in first 8000 bytes
    with open(path, "rb") as f:
        return b"\0" in f.read(8000)


def compare_files(left, right):
    if sha256_file(left) == sha256_file(right):
        return
    if is_binary(left) or is_binary(right):
        yield f"Binary files {left} and {right} differ"
        return
    if max(os.path.getsize(left), os.path.getsize(right)) > MAX_DIFF_SIZE:
        yield f"Files {left} and {right} differ (too big to diff)"
        return
    with open(left, "rb") as fl, open(right, "rb") as fr:
        a, b = fl.read(), fr.read()
    for line in difflib.diff_bytes(difflib.unified_diff, a.splitlines(True), b.splitlines(True),
                                   os.fsencode(left), os.fsencode(right)):
        yield line.decode(errors="replace").rstrip("\n")


def compare_trees(left, right):
    if os.path.islink(left) or os.path.islink(right):
        # never follow links: a dir link can loop back into the tree
        if not (os.path.islink(left) and os.path.islink(right)
                and os.readlink(left) == os.readlink(right)):
            yield f"Symlinks {left} and {right} differ"
    elif os.path.isdir(left) and os.path.isdir(right):
        # don't use dc.diff_files: dircmp only compares size+mtime
        dc = filecmp.dircmp(left, right, ignore=[])  # default skips .git, tags, etc.
        for name in dc.left_only:
            yield f"Only in {left}: {name}"
        for name in dc.right_only:
            yield f"Only in {right}: {name}"
        for name in dc.common:
            yield from compare_trees(os.path.join(left, name), os.path.join(right, name))
    elif os.path.isfile(left) and os.path.isfile(right):
        yield from compare_files(left, right)
    else:
        yield f"Can't compare {left} and {right}"


def _limit_diff_output(diffs, max_lines=MAX_DIFF_LINES):
    if max_lines < 0:
        raise ValueError("max_lines must be non-negative")
    if max_lines == 0:
        if next(iter(diffs), None) is None:
            return []
        return ["... (diff output disabled; set --max-diff-lines above 0 to show)"]

    lines = []
    omitted = 0
    for line in diffs:
        if len(lines) < max_lines:
            lines.append(line)
        else:
            omitted += 1
    if omitted:
        lines.append(f"... ({omitted} more lines omitted)")
    return lines


def set_check_status(sw360, release_id, source, attachment_id, dry_run=False):
    if dry_run:
        print("-> Source OK, but checkStatus update disabled. Please consider manually fixing",
              sw360.url+"group/guest/components/-/component/release/detailRelease/"+release_id)
        return
    min_days = int(os.environ.get("DAYS_BEFORE_SRC_ACCEPT", "14"))
    try:
        created_on = datetime.strptime(source['createdOn'], "%Y-%m-%d")
    except ValueError:
        print("-> Couldn't set checkStatus (error parsing createdOn).")
        return

    if (datetime.now() - created_on).days < min_days:
        print("-> New upload by", source['createdBy'],
              "on", source['createdOn'],
              "- won't set checkStatus yet.")
        return

    # workaround for https://github.com/sw360/sw360python/issues/1
    r = requests.patch(
            sw360.url+"/resource/api/releases/"
            + release_id + "/attachment/" + attachment_id,
            headers=sw360.api_headers,
            json={"checkStatus": "ACCEPTED"})
    if not r.ok:
        print("Error in setting checkStatus:", r.text)
    else:
        print("-> checkStatus set to ACCEPTED.")


def split_verifiers(args):
    return [v for arg in args for v in arg.split()]


def load_verified_sources(path):
    if path is None:
        return set()
    with open(path, "rb") as f:
        data = tomllib.load(f)
    attachments = data.get("attachment", [])
    if set(data) - {"attachment"} or not isinstance(attachments, list) or not all(
            isinstance(a, dict) and isinstance(a.get("purl"), str)
            and isinstance(a.get("sha1"), str) for a in attachments):
        raise ValueError("expected only [[attachment]] tables with string purl and sha1")
    return {(str(PackageURL.from_string(a["purl"])), a["sha1"]) for a in attachments}


def verify_sources(bom, sw360_url, sw360_token, trusted_verifiers,
                   sbom_dir=None, pkg_dir=None, set_accepted=True,
                   max_diff_lines=MAX_DIFF_LINES, verified_sources=frozenset()):
    if max_diff_lines < 0:
        raise ValueError("max_diff_lines must be non-negative")

    trusted_verifiers = split_verifiers(trusted_verifiers)
    if len(sw360_token) > 100:
        oauth2 = True
    else:
        oauth2 = False
    sw360 = SW360(sw360_url, sw360_token, oauth2=oauth2)

    sw360.login_api()

    for item in bom.components:
        print()
        source_check = get_cdx(item, "Sw360SourceFileCheck")
        if source_check == "passed":
            print("Skipping", item.name, item.version,
                  "- already checked")
            continue

        if source_check != "force-content-check":
            set_cdx(item, "Sw360SourceFileCheck", "failed")

        if get_cdx(item, "MapResult") in (MapResult.MATCH_BY_NAME,
                                          MapResult.NO_MATCH):
            print("Skipping", item.name, item.version,
                  "- MapResult is", get_cdx(item, "MapResult"))
            continue

        sw360id = get_cdx(item, "Sw360Id")
        if not sw360id:
            print("ERROR: no sw360id in BOM!")
            continue
        release = sw360.get_release(sw360id)

        attachments = release.get("_embedded", {}).get("sw360:attachments", [])
        sources = []
        for ata in attachments:
            if ata["attachmentType"] not in ("SOURCE", "SOURCE_SELF"):
                continue
            info = sw360.get_attachment_by_url(ata["_links"]["self"]["href"])
            if info.get("checkStatus", "") != "REJECTED":
                sources.append(info)

        set_cdx(item, "Sw360SourceAttachments",
                json.dumps([[s['filename'], s['sha1']] for s in sources]))
        if sources and all((str(item.purl), s["sha1"]) in verified_sources for s in sources):
            set_cdx(item, "Sw360SourceFileCheck", "passed")
            print("OK:", item.name, item.version, "release", sw360id,
                  "manually verified (see --verified-sources)")
            continue

        if len(sources) != 1:
            print("ERROR:", len(sources), "sources found")
            set_cdx(item, "Sw360SourceFileCheck", "multiple-sources")
            continue

        attachment_id = sources[0]['_links']['self']['href']
        attachment_id = sw360.get_id_from_href(attachment_id)

        print("checking", item.name, "release", sw360id,
              "- attachment", attachment_id,
              "(source check forced)" if source_check == "force-content-check" else "")
        # print("createdBy:", sources[0]['createdBy'],
        #       "on", sources[0]['createdOn'])
        checkedby = sources[0].get('checkedBy', "")
        # print("checkStatus:", sources[0]['checkStatus'], "by", checkedby)
        if (source_check != "force-content-check"
                and sources[0]['checkStatus'] == 'ACCEPTED'
                and checkedby in trusted_verifiers):
            set_cdx(item, "Sw360SourceFileCheck", "passed")
            print("OK: Trusted verifier", checkedby,
                  "approved on", sources[0].get('checkedOn'))
            continue

        if get_cdx(item, "SourceFileDownload") == "failed":
            print("Skipping", item.name, item.version,
                  "- Debian download failed")
            continue

        source_ext_ref = CycloneDxSupport.get_ext_ref_source_file(item)
        # quick pass (capywfa pass 2) has no local sources; content check runs in pass 5
        if not source_ext_ref or (pkg_dir is None and sbom_dir is None):
            if sources[0]['checkStatus'] == 'ACCEPTED':
                print("INFO:", item.name, item.version, "accepted by", checkedby,
                      "- not a trusted verifier (-vf)")
            if pkg_dir is not None or sbom_dir is not None:
                print("WARNING: no local sources, skipping content check")
            continue

        if sources[0]['sha1'] == CycloneDxSupport.get_source_file_hash(item):
            set_cdx(item, "Sw360SourceFileCheck", "passed")
            print("OK: Hash match.")
            set_check_status(sw360, sw360id, sources[0], attachment_id,
                             dry_run=(source_check == "force-content-check"
                                      or not set_accepted))
            continue

        sw360_file = sources[0]['filename']
        # used as a local path, must not escape verify/
        if sw360_file in ("", ".", "..") or os.path.basename(sw360_file) != sw360_file:
            print("ERROR: unsafe attachment filename", repr(sw360_file))
            continue
        sw360_path = os.path.join("verify", sw360_file)
        try:
            sw360.download_attachment(
                sw360_path,
                sources[0]['_links']['sw360:downloadLink']['href'])
        except SW360Error as err:
            print("ERROR during SW360 download", err)
            continue
        sw360_unpack_path = "verify/sw360-"+sw360_file+"-unzip"
        os.mkdir(sw360_unpack_path)
        unpack(sw360_path, sw360_unpack_path)
        found = glob.glob(os.path.join(sw360_unpack_path, "*"))
        while len(found) == 1:
            sw360_unpack_path = found[0]
            found = glob.glob(os.path.join(sw360_unpack_path, "*"))

        our_path = resolve_local_source_url(
            source_ext_ref, sbom_dir or "", pkg_dir or "")
        if not our_path:
            print("ERROR - local source", source_ext_ref, "missing!")
            continue
        our_file = os.path.basename(our_path)
        our_unpack_path = "verify/local-" + our_file + "-unzip"
        os.mkdir(our_unpack_path)
        unpack(our_path, our_unpack_path)
        found = glob.glob(os.path.join(our_unpack_path, "*"))
        while len(found) == 1:
            our_unpack_path = found[0]
            found = glob.glob(os.path.join(our_unpack_path, "*"))

        diffs = _limit_diff_output(
            compare_trees(our_unpack_path, sw360_unpack_path), max_diff_lines)
        if not diffs:
            print("OK:", sw360_file, "identical to", our_file)
            set_cdx(item, "Sw360SourceFileCheck", "passed")
            shutil.rmtree("verify/local-"+our_file+"-unzip")
            shutil.rmtree("verify/sw360-"+sw360_file+"-unzip")
            os.remove("verify/"+sw360_file)
            set_check_status(sw360, sw360id, sources[0], attachment_id,
                             dry_run=(source_check == "force-content-check"
                                      or not set_accepted))
        else:
            print("ERROR - source files differ!")
            print("\n".join(diffs))
            set_cdx(item, "Sw360SourceFileCheck", "failed")

    return bom


def main():
    parser = argparse.ArgumentParser(
        description="Verify uploaded sources in SW360 are identical to local ones.")
    parser.add_argument("-u", "--sw360-url", help="SW360 URL", required=True)
    parser.add_argument("-t", "--sw360_token", help="SW360 token", required=True)
    parser.add_argument("-i", "--input", help="SBOM file in CycloneDX format", required=True)
    parser.add_argument("-s", "--sources", help="package directory containing sources")
    parser.add_argument("-vf", "--trusted-verifiers", help="Trusted attachment verifiers",
                        metavar="EMAIL", nargs="+", required=True)
    parser.add_argument("--max-diff-lines", type=int, default=MAX_DIFF_LINES, metavar="N",
                        help="Maximum unified diff lines to show (0 disables diffs; "
                             f"default: {MAX_DIFF_LINES})")
    parser.add_argument("--no-set-accepted", action="store_true",
                        help="Don't set checkStatus to ACCEPTED in SW360 for verified sources")
    parser.add_argument("--verified-sources", metavar="FILE",
                        help="TOML file with manually verified SW360 source attachments")
    args = parser.parse_args()
    if args.max_diff_lines < 0:
        parser.error("--max-diff-lines must be non-negative")
    try:
        verified_sources = load_verified_sources(args.verified_sources)
    except (OSError, ValueError) as err:
        parser.error(f"--verified-sources: {err}")

    bom = CaPyCliBom.read_sbom(args.input)

    os.mkdir("verify")
    verify_sources(bom,
                   sw360_url=args.sw360_url,
                   sw360_token=args.sw360_token,
                   trusted_verifiers=args.trusted_verifiers,
                   sbom_dir=os.path.dirname(os.path.abspath(args.input)),
                   pkg_dir=args.sources,
                   max_diff_lines=args.max_diff_lines,
                   set_accepted=not args.no_set_accepted,
                   verified_sources=verified_sources)


if __name__ == "__main__":
    main()
