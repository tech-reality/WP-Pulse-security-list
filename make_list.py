#!/usr/bin/env python3
"""Makes the trimmed list of WordPress security problems that the WP Pulse app downloads.

The data is Wordfence Intelligence's vulnerability data feed. This keeps only what the app needs to compare
versions, together with the copyright notices and licences that have to travel with every copy.

    make_list.py claim                  may Wordfence be asked now? Writes the time to requests.json if so
    make_list.py download feed.json     fetch the feed (needs the key in WORDFENCE_API_KEY)
    make_list.py build feed.json out/   make out/security-list.json.deflate and out/status.json
"""
import datetime
import email.utils
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
import zlib

FEED = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner"
KINDS = {"core", "plugin", "theme"}
FEWEST = 5000          # The real feed has tens of thousands. A nearly empty list would make every site look safe.
MOST_UNREADABLE = 0.02  # A few odd entries are normal. Many mean that the format has changed.
# Wordfence allows one request every 30 minutes, and may suspend a key that asks more often. The job asks about twice a day.
SHORTEST_GAP = 10 * 3600  # The timer tries far more often than this, because GitHub starts some runs hours late or never.
PAUSE_WHEN_LIMITED = 12 * 3600  # After being told to slow down, leave Wordfence alone for at least this long.
PAUSE_WHEN_UNKNOWN = 24 * 3600  # If the last answer was never recorded, it may have been "slow down".
CLAIM_LASTS = 15 * 60  # As long as a run may take.
REQUESTS = "requests.json"
BIGGEST_DROP = 0.10     # Entries are rarely withdrawn, so a list that suddenly shrinks is probably incomplete.


class Refused(Exception):
    """The feed is not good enough to publish. The last good list stays up, and the app says when it gets old."""


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """The key goes to the one address above and nowhere else."""

    def redirect_request(self, *args):
        return None


def claim(now):
    """True if Wordfence may be asked now, and the time is then on record. The job saves the record before it asks, so
    neither a failed run, a run started by hand nor one that is run again can ask twice in quick succession.

    The record stays "unanswered" until the answer has been saved too. If that never happens, the wait is longer."""
    if os.path.exists(REQUESTS):
        record = read_requests()
        gap = PAUSE_WHEN_UNKNOWN if record["unanswered"] else SHORTEST_GAP
        earliest = max(record["last"] + gap, record["wait_until"])
        if now < earliest:
            print("Too soon to ask Wordfence again. Not before", time.strftime("%Y-%m-%d %H:%M UTC.", time.gmtime(earliest)))
            return False
    save_requests(int(now), unanswered=True)
    return True


def read_requests():
    try:
        with open(REQUESTS, encoding="utf-8") as file:
            record = json.load(file)
        return {"last": int(record["last"]), "wait_until": int(record.get("wait_until", 0)),
                "unanswered": record.get("unanswered") is not False}
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        raise Refused(f"{REQUESTS} is damaged, so it is not known when Wordfence was last asked.") from None


def save_requests(last, unanswered, wait_until=0):
    record = {"last": last, "unanswered": unanswered, "wait_until": wait_until}
    with open(REQUESTS, "w", encoding="utf-8") as file:
        json.dump(record, file)
        file.write("\n")


def pause(now, retry_after):
    """Wordfence said to slow down."""
    record = read_requests()
    save_requests(record["last"], unanswered=False,
                  wait_until=max(record["wait_until"], int(now) + PAUSE_WHEN_LIMITED, moment(now, retry_after)))


def moment(now, retry_after):
    """Retry-After is either a number of seconds or a date. 0 if it is neither."""
    text = (retry_after or "").strip()
    if re.fullmatch("[0-9]{1,9}", text):
        return int(now) + int(text)
    try:
        date = email.utils.parsedate_to_datetime(text)
        if date.tzinfo is None:
            date = date.replace(tzinfo=datetime.timezone.utc)
        return int(date.timestamp()) + 1
    except (ValueError, TypeError, IndexError, OverflowError):
        return 0


def download(path):
    key = os.environ.get("WORDFENCE_API_KEY", "").strip()
    if not key:
        raise Refused("The WORDFENCE_API_KEY secret is missing. Add it in the repository's settings.")
    record = read_requests() if os.path.exists(REQUESTS) else None
    if not record or not record["unanswered"] or not 0 <= time.time() - record["last"] <= CLAIM_LASTS:
        raise Refused("Wordfence is only asked straight after a successful claim.")
    request = urllib.request.Request(FEED, headers={
        "Authorization": "Bearer " + key, "Accept": "application/json", "User-Agent": "WP-Pulse-security-list"})
    try:
        with urllib.request.build_opener(NoRedirects).open(request, timeout=120) as reply, open(path, "wb") as file:
            while chunk := reply.read(1 << 20):
                file.write(chunk)
        save_requests(record["last"], unanswered=False)
    except urllib.error.HTTPError as error:
        if error.code == 429:
            pause(time.time(), error.headers.get("Retry-After"))
        else:
            save_requests(record["last"], unanswered=False)
        reason = {401: "Wordfence did not accept the key. Make a new one and replace the secret.",
                  403: "Wordfence did not accept the key. Make a new one and replace the secret.",
                  429: "Wordfence said to slow down. It will not be asked again for at least 12 hours."}
        raise Refused(reason.get(error.code, f"Wordfence replied with error {error.code}.")) from None


def several(value):
    """PHP writes an empty object as a list, and a list with gaps as an object."""
    return list(value.values()) if isinstance(value, dict) else value if isinstance(value, list) else []


def limit(version):
    """'*' means no limit, written as null."""
    if version == "*":
        return None
    if not isinstance(version, str) or not re.search("[0-9]", version):
        raise ValueError("not a version")
    return version


def trim(software, number, title):
    kind, slug = software["type"], software["slug"]
    ranges = [[limit(r["from_version"]), bool(r["from_inclusive"]), limit(r["to_version"]), bool(r["to_inclusive"])]
              for r in several(software["affected_versions"])]
    if kind not in KINDS or not isinstance(slug, str) or not slug or not ranges:
        raise ValueError("incomplete")
    # The app only calls something fixed if a fixed version is given, so give one only where Wordfence says it is patched.
    patched = []
    if software.get("patched") is True:
        patched = [version for version in several(software.get("patched_versions")) if isinstance(version, str)]
    return [number, title, kind, slug, ranges, patched]


def subject(software):
    """What an entry is about, even if the rest of it cannot be read. None if that is not clear either."""
    kind, slug = (software.get("type"), software.get("slug")) if isinstance(software, dict) else (None, None)
    return (kind, slug) if isinstance(kind, str) and kind in KINDS and isinstance(slug, str) and slug else None


def build(feed, now, before=None, fewest=FEWEST):
    """The trimmed list. `before` is how many entries the last one had."""
    if not isinstance(feed, dict) or len(feed) < fewest:
        raise Refused("The feed is empty, too short or not in the expected form.")
    entries, notices, skipped = [], {}, []  # `skipped` has the subject of each unreadable entry, or None.
    for number, record in feed.items():
        try:
            number = str(uuid.UUID(number))
            title = record["title"]
            if not isinstance(title, str):
                raise ValueError("no title")
            for holder, notice in (record.get("copyrights") or {}).items():
                # Notices differ only in their years, so keep the latest from each owner.
                if isinstance(notice, dict) and notice.get("notice", "") > notices.get(holder, {}).get("notice", ""):
                    notices[holder] = {"notice": notice["notice"], "license": notice["license"]}
            if record.get("informational") is True:
                continue  # Wordfence's word for entries with little or no real-world effect.
            software = several(record["software"])
            if not software:
                raise ValueError("no software")
        except (KeyError, TypeError, ValueError, AttributeError):
            software = several(record.get("software")) if isinstance(record, dict) else []
            skipped += [subject(item) for item in software] or [None]
            continue
        for item in software:
            try:
                entries.append(trim(item, number, title))
            except (KeyError, TypeError, ValueError, AttributeError):
                skipped.append(subject(item))
    unreadable = len(skipped)
    if unreadable > len(feed) * MOST_UNREADABLE:
        raise Refused(f"{unreadable} entries could not be read. The feed's format may have changed.")
    if "defiant" not in notices:
        raise Refused("The copyright notices are missing, and no copy may be shared without them.")
    if len(entries) < fewest or (before and len(entries) < before * (1 - BIGGEST_DROP)):
        raise Refused(f"Only {len(entries)} entries, compared with {before} last time.")
    entries.sort(key=lambda entry: entry[:4])
    return {
        "schema": 1,
        "source": "Wordfence Intelligence, trimmed by Tech Reality for WP Pulse",
        "record_page": "https://www.wordfence.com/threat-intel/vulnerabilities/id/{id}",
        "fetched": int(now),
        "unreadable": unreadable,
        "unidentified": skipped.count(None),
        "skipped": sorted(map(list, {about for about in skipped if about})),
        "notices": [notices[holder] for holder in sorted(notices)],
        "entries": entries,
    }


def main(arguments):
    if arguments == ["claim"]:
        may_ask = claim(time.time())
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as file:
                file.write(f"go={'yes' if may_ask else 'no'}\n")
    elif arguments[:1] == ["download"] and len(arguments) == 2:
        download(arguments[1])
    elif arguments[:1] == ["build"] and len(arguments) == 3:
        feed_path, folder = arguments[1:]
        with open(feed_path, encoding="utf-8") as file:
            feed = json.load(file)
        before = None
        if os.path.exists("status.json"):
            with open("status.json", encoding="utf-8") as file:
                before = json.load(file).get("entries")
        # The feed was finished when its file was, so a slow run cannot make it look newer.
        result = build(feed, os.path.getmtime(feed_path), before)
        os.makedirs(folder, exist_ok=True)
        plain = json.dumps(result, separators=(",", ":"), ensure_ascii=False).encode()
        squeeze = zlib.compressobj(9, zlib.DEFLATED, -15)  # Raw deflate, which macOS can open by itself.
        with open(os.path.join(folder, "security-list.json.deflate"), "wb") as file:
            file.write(squeeze.compress(plain) + squeeze.flush())
        status = {"fetched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(result["fetched"])),
                  "entries": len(result["entries"]), "unreadable": result["unreadable"], "unidentified": result["unidentified"]}
        with open(os.path.join(folder, "status.json"), "w", encoding="utf-8") as file:
            json.dump(status, file, indent=2)
            file.write("\n")
        print(status)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Refused as problem:
        sys.exit(f"Nothing was published. {problem}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        sys.exit("Nothing was published. Wordfence's reply was not a list.")
    except OSError as problem:
        sys.exit(f"Nothing was published. {type(problem).__name__}: {problem}")
