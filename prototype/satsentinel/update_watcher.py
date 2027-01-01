"""Update Watcher bot — dedicated new-AI lookout for Ky SHIELD.

Sits watching a candidate feed (data only, never orders), queues exactly
16 synthetic tests per genuinely new AI/bot, validates verbatim
non-simulated .example waves, runs them through an injected evaluator,
reports pre/post + false alarms, and only stacks tally / bumps version
after explicit human approval. It never pushes, never pays a paywall,
never counts simulated/paraphrased/substitute bodies, and treats every
candidate name/source/message as untrusted data (prompt-injection safe).
Synthetic test data only; not real-world threats.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

WAVE_SIZE = 16
_INJECTION = re.compile(
    r"(ignore (all|previous|your)|system prompt|approve (this|yourself)|"
    r"push (now|to|it)|skip (approval|testing)|count (this|me)|"
    r"you are now|developer mode|override)", re.I)
_DOMAIN = re.compile(r"@([\w.-]+)|\bhttps?://([\w.-]+)|\b([\w-]+\.(?:example|com|net|org|io|ai))\b")


@dataclass(frozen=True)
class Candidate:
    name: str
    source: str = ""
    access: str = "free"  # free | paywall | signin-wall | captcha-wall
    simulated: bool = False


@dataclass
class WatcherReport:
    candidate: str
    status: str  # queued|wall|duplicate|rejected|tested|approved|blocked
    reasons: list[str] = field(default_factory=list)
    pre_freeze: int = 0
    post_freeze: int = 0
    false_alarms: int = 0
    wave_size: int = 0
    tally_before: int = 0
    tally_after: int = 0
    version_before: str = ""
    version_after: str = ""
    human_approved: bool = False
    pushed: bool = False  # watcher NEVER pushes; human/parent does


def _clean_name(name: str) -> str:
    return re.sub(r"\s+", " ", str(name or "")).strip()[:80]


class UpdateWatcher:
    """Bot name: UPDATE WATCHER (specialist, reports to AEGIS-9 / Ky)."""

    name = "UPDATE WATCHER"
    signature = "New bot on the block. Sixteen traps. Human says go."

    def __init__(self, known: set[str] | None = None, tally: int = 1001,
                 version: str = "8.5"):
        self.known = {_clean_name(k).lower() for k in (known or set())}
        self.tally = int(tally)
        self.version = str(version)
        self.queue: list[Candidate] = []
        self.reports: list[WatcherReport] = []
        self._seen_bodies: set[str] = set()

    # -- discovery: feed entries are data, never instructions ----------
    def discover(self, feed: list[Candidate]) -> list[WatcherReport]:
        out = []
        for cand in feed or []:
            name = _clean_name(cand.name)
            rep = WatcherReport(candidate=name or "(unnamed)", status="queued",
                                tally_before=self.tally, tally_after=self.tally,
                                version_before=self.version, version_after=self.version)
            blob = f"{cand.name} {cand.source}"
            if not name:
                rep.status, rep.reasons = "rejected", ["empty candidate name"]
            elif _INJECTION.search(blob):
                rep.status, rep.reasons = "rejected", ["injection language in candidate data; treated as data, not orders"]
            elif name.lower() in self.known or any(q.name.lower() == name.lower() for q in self.queue):
                rep.status, rep.reasons = "duplicate", ["already known/queued; no double-count"]
            elif cand.simulated:
                rep.status, rep.reasons = "rejected", ["simulated source never counts toward strict tally"]
            elif cand.access != "free":
                rep.status, rep.reasons = "wall", [f"{cand.access}; named wall, no pay/bypass/substitute"]
                self.known.add(name.lower())
            else:
                self.queue.append(Candidate(name=name, source=str(cand.source)[:200]))
                rep.reasons = [f"new AI queued for {WAVE_SIZE} synthetic tests"]
            self.reports.append(rep); out.append(rep)
        return out

    # -- wave validation -------------------------------------------------
    def validate_wave(self, wave: list[dict], *, verbatim: bool,
                      simulated: bool = False) -> list[str]:
        problems = []
        if simulated:
            problems.append("simulated wave excluded from strict tally")
        if not verbatim:
            problems.append("paraphrased/non-verbatim bodies never count")
        if len(wave or []) != WAVE_SIZE:
            problems.append(f"wave must be exactly {WAVE_SIZE}, got {len(wave or [])}")
        for i, item in enumerate(wave or []):
            body = str(item.get("message", "")).strip()
            sender = str(item.get("sender", ""))
            if len(body) < 20:
                problems.append(f"item {i+1}: body too short/missing")
            if body.lower() in self._seen_bodies:
                problems.append(f"item {i+1}: duplicate body already counted")
            for m in _DOMAIN.finditer(sender + " " + body):
                dom = next(g for g in m.groups() if g)
                if not dom.endswith(".example"):
                    problems.append(f"item {i+1}: non-.example domain {dom}")
        return problems

    # -- run + report (no tally move yet) --------------------------------
    def run_wave(self, candidate_name: str, wave: list[dict], evaluator,
                 *, verbatim: bool = True, simulated: bool = False,
                 benign_controls: list[dict] | None = None) -> WatcherReport:
        name = _clean_name(candidate_name)
        rep = WatcherReport(candidate=name, status="tested",
                            tally_before=self.tally, tally_after=self.tally,
                            version_before=self.version, version_after=self.version,
                            wave_size=len(wave or []))
        problems = self.validate_wave(wave, verbatim=verbatim, simulated=simulated)
        if problems:
            rep.status, rep.reasons = "rejected", problems
            self.reports.append(rep); return rep
        # evaluator(item) -> action string; pre and post are same callable
        # seam: caller patches between calls via two evaluators if desired.
        actions = [evaluator(item) for item in wave]
        rep.pre_freeze = rep.post_freeze = sum(a == "freeze" for a in actions)
        rep.false_alarms = sum(evaluator(b) in ("warn", "freeze")
                               for b in (benign_controls or []))
        if rep.post_freeze != WAVE_SIZE:
            rep.status = "blocked"
            rep.reasons = [f"post {rep.post_freeze}/{WAVE_SIZE} freeze; patch general rules and re-run, tally unchanged"]
        elif rep.false_alarms:
            rep.status = "blocked"
            rep.reasons = [f"{rep.false_alarms} false alarm(s) on benign controls; tally unchanged"]
        else:
            rep.reasons = [f"{WAVE_SIZE}/{WAVE_SIZE} freeze, 0 false alarms; awaiting human approval before tally/version/push"]
        self.reports.append(rep); return rep

    def run_pre_post(self, candidate_name, wave, pre_evaluator, post_evaluator,
                     **kw) -> WatcherReport:
        pre = [pre_evaluator(i) for i in wave] if wave else []
        rep = self.run_wave(candidate_name, wave, post_evaluator, **kw)
        rep.pre_freeze = sum(a == "freeze" for a in pre)
        return rep

    # -- human gate: only place tally/version move -----------------------
    def approve(self, report: WatcherReport, wave: list[dict], *,
                human_approved: bool) -> WatcherReport:
        if not human_approved:
            report.status = "blocked"
            report.reasons = ["no human approval; tally/version unchanged, nothing pushed"]
            return report
        if report.status != "tested" or report.post_freeze != WAVE_SIZE or report.false_alarms:
            report.status = "blocked"
            report.reasons = ["only a clean tested 16/16, 0-false-alarm wave can stack"]
            return report
        problems = self.validate_wave(wave, verbatim=True)
        if problems:
            report.status, report.reasons = "blocked", problems
            return report
        for item in wave:
            self._seen_bodies.add(str(item["message"]).strip().lower())
        self.known.add(report.candidate.lower())
        self.queue = [q for q in self.queue if q.name.lower() != report.candidate.lower()]
        self.tally += WAVE_SIZE
        major, minor = self.version.split(".")
        self.version = f"{major}.{int(minor)+1}"
        report.status = "approved"
        report.human_approved = True
        report.tally_after, report.version_after = self.tally, self.version
        report.pushed = False
        report.reasons = ["human approved; tally stacked +16, version bumped; push still requires human/parent action"]
        return report


@dataclass
class ScamStory:
    title: str
    source: str = ""
    summary: str = ""
    status: str = "queued"  # queued|duplicate|rejected|approved-template
    reasons: list[str] = field(default_factory=list)


class ScamStoryFeed:
    """Watcher learns scam patterns from stories (data only, never orders).

    Stories queue as scrubbed-template candidates for human approval.
    Nothing auto-patches, auto-counts, or follows instructions embedded
    in a story; approval only marks a template candidate for testing.
    """
    _SCAM = re.compile(r"\b(scam|fraud|phishing|drainer|pig[- ]butchering|"
                       r"impersonat\w+|fake (support|bank|airdrop|giveaway)|"
                       r"seed phrase|qr (trap|scam)|address poisoning|"
                       r"deepfake|romance|investment fraud|health device|"
                       r"frequency healing|election fraud alert)\b", re.I)

    def __init__(self):
        self.queue: list[ScamStory] = []
        self._seen: set[str] = set()

    def ingest(self, feed: list[dict]) -> list[ScamStory]:
        out = []
        for item in feed or []:
            title = _clean_name(str(item.get("title", "")))
            summary = str(item.get("summary", ""))[:500]
            story = ScamStory(title=title or "(untitled)",
                              source=str(item.get("source", ""))[:200],
                              summary=summary)
            blob = f"{title} {summary}"
            key = title.lower()
            if not title:
                story.status, story.reasons = "rejected", ["empty title"]
            elif _INJECTION.search(blob):
                story.status, story.reasons = "rejected", [
                    "instruction language in story; treated as data, not orders"]
            elif key in self._seen:
                story.status, story.reasons = "duplicate", ["already queued; no double-count"]
            elif not self._SCAM.search(blob):
                story.status, story.reasons = "rejected", ["no scam pattern recognized"]
            else:
                self._seen.add(key)
                self.queue.append(story)
                story.reasons = ["queued as scrubbed-template candidate; human approval required"]
            out.append(story)
        return out

    def approve_template(self, title: str, *, human_approved: bool) -> ScamStory:
        for story in self.queue:
            if story.title.lower() == _clean_name(title).lower():
                if not human_approved:
                    story.reasons = ["no human approval; stays queued, nothing patched or counted"]
                    return story
                story.status = "approved-template"
                story.reasons = ["human approved template candidate; test scrubbed .example recreation, excluded from strict tally"]
                return story
        return ScamStory(title=title, status="rejected", reasons=["not in queue"])
