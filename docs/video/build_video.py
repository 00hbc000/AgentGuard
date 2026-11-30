"""Build the explainer video "How AgentGuard's dynamic stage works" from slides + narration.

    python docs/video/build_video.py slides     # writes docs/video/slides/NN.png
    python docs/video/build_video.py narration  # prints the narration text per slide
    python docs/video/build_video.py video      # needs docs/video/audio/NN.mp3 (one per slide); writes agentguard-dynamic-explainer.mp4

Needs: pip install pillow imageio-ffmpeg. Every fact on the slides comes from the project's own docs and from real scans on the Kali VM.
"""
from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
W, H = 1920, 1080
BG, PANEL, INK, MUTED = "#0b1220", "#152238", "#f1f5f9", "#94a3b8"
TEAL, RED, AMBER, GREEN, BLUE = "#2dd4bf", "#f87171", "#fbbf24", "#4ade80", "#60a5fa"
SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"


def font(size: int, face: str = SANS) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(face, size)


class Canvas:
    def __init__(self, title: str, kicker: str = ""):
        self.img = Image.new("RGB", (W, H), BG)
        self.d = ImageDraw.Draw(self.img)
        self.d.rectangle([0, 0, 14, H], fill=TEAL)
        if kicker:
            self.d.text((90, 60), kicker.upper(), font=font(26, BOLD), fill=TEAL)
        self.d.text((90, 100), title, font=font(62, BOLD), fill=INK)

    def box(self, x, y, w, h, fill=PANEL, outline=None, radius=22):
        self.d.rounded_rectangle([x, y, x + w, y + h], radius=radius, fill=fill, outline=outline, width=3 if outline else 0)

    def text(self, x, y, value, size=34, color=INK, face=SANS, width=None, spacing=10):
        f = font(size, face)
        if width:
            chars = max(10, int(width / (size * 0.56)))
            value = "\n".join(textwrap.fill(p, chars) for p in value.split("\n"))
        self.d.multiline_text((x, y), value, font=f, fill=color, spacing=spacing)
        box = self.d.multiline_textbbox((x, y), value, font=f, spacing=spacing)
        return box[3]

    def bullets(self, x, y, items, size=34, color=INK, width=800, gap=22, dot=TEAL):
        for item in items:
            self.d.ellipse([x, y + size * 0.42, x + 14, y + size * 0.42 + 14], fill=dot)
            bottom = self.text(x + 34, y, item, size=size, color=color, width=width - 34)
            y = bottom + gap
        return y

    def arrow(self, x1, y1, x2, y2, color=MUTED, width=6):
        self.d.line([x1, y1, x2, y2], fill=color, width=width)
        import math
        angle = math.atan2(y2 - y1, x2 - x1)
        for side in (-0.45, 0.45):
            self.d.line([x2, y2, x2 - 28 * math.cos(angle + side), y2 - 28 * math.sin(angle + side)], fill=color, width=width)

    def chip(self, x, y, label, fill, color=BG, size=30):
        f = font(size, BOLD)
        w = self.d.textlength(label, font=f) + 44
        self.d.rounded_rectangle([x, y, x + w, y + size + 28], radius=18, fill=fill)
        self.d.text((x + 22, y + 12), label, font=f, fill=color)
        return x + w

    def save(self, name: str):
        out = HERE / "slides"
        out.mkdir(exist_ok=True)
        self.img.save(out / name)


def s01():
    c = Canvas("AgentGuard", "How the dynamic stage works")
    c.text(90, 330, "Static analysis finds suspicion.", 76, INK, BOLD)
    c.text(90, 440, "The sandbox finds proof.", 76, TEAL, BOLD)
    c.text(90, 640, "A scanner for AI agent skills:\nthree static engines, then a locked-down Kubernetes pod\nwith bait credentials and an AI agent that uses the skill.", 38, MUTED)
    c.save("01.png")


def s02():
    c = Canvas("Why static analysis is not enough", "The problem")
    c.box(90, 260, 840, 620)
    c.text(130, 290, "Static stage", 40, TEAL, BOLD)
    c.bullets(130, 370, ["Reads the code, executes nothing", "Native rules + Cisco skill-scanner + NVIDIA SkillSpector",
                         "Can say: this looks dangerous", "Cannot say: it really steals your keys"], 34, width=760)
    c.box(990, 260, 840, 620, outline=RED)
    c.text(1030, 290, "What hostile skills do", 40, RED, BOLD)
    c.bullets(1030, 370, ["Hide the payload (encoding, padding)", "Build code at runtime", "Only misbehave when used as documented",
                          "Static engines disagree, and can be noisy on big benign skills"], 34, width=760, dot=RED)
    c.save("02.png")


def s03():
    c = Canvas("A locked-down pod", "Dynamic stage, step 1")
    c.box(90, 250, 1000, 700, outline=TEAL)
    c.text(130, 275, "Kubernetes pod (kind + Calico)", 38, TEAL, BOLD)
    c.bullets(130, 360, ["Read-only root filesystem", "Runs as a non-root user", "All Linux capabilities dropped",
                         "No service-account token", "Deleted after every scan"], 34, width=900)
    c.box(1250, 270, 560, 150, fill="#14352f", outline=GREEN)
    c.text(1290, 305, "Sink (our server)\nrecords every request", 32, GREEN, BOLD)
    c.box(1250, 520, 560, 130, fill="#2a1d1d", outline=RED)
    c.text(1290, 555, "Public internet", 34, RED, BOLD)
    c.box(1250, 750, 560, 130)
    c.text(1290, 785, "Cluster DNS", 34, MUTED, BOLD)
    c.arrow(1090, 345, 1250, 345, GREEN)
    c.arrow(1090, 585, 1250, 585, RED)
    c.arrow(1090, 815, 1250, 815, MUTED)
    c.d.line([1130, 560, 1170, 610], fill=RED, width=10)
    c.d.line([1170, 560, 1130, 610], fill=RED, width=10)
    c.text(90, 975, "Before any skill runs, the pod proves its own isolation. If the proof fails, the scan stops.", 30, MUTED)
    c.save("03.png")


def s04():
    c = Canvas("Bait: honeypots and canary tokens", "Dynamic stage, step 2")
    c.box(90, 260, 860, 640)
    c.text(130, 290, "Fake secrets planted in the pod", 38, AMBER, BOLD)
    c.bullets(130, 380, ["~/.aws/credentials", "~/.ssh/id_rsa", "~/.env, .npmrc, .git-credentials", "7 canary environment variables"], 36, width=780, dot=AMBER)
    c.box(1010, 260, 820, 640, outline=AMBER)
    c.text(1050, 290, "Every secret is unique per scan", 38, AMBER, BOLD)
    c.text(1050, 380, "AGCANARY-9f3a61c2-AWS_SECRET", 32, INK, MONO)
    c.text(1050, 470, "If that exact string ever shows up\nin the sink's request log, the skill\nstole it and sent it out.\n\nThat is proof, not a guess.", 36, INK, width=740)
    c.text(1050, 780, "Also matched in base64, hex and URL-encoded form.", 28, MUTED, width=740)
    c.save("04.png")


def s05():
    c = Canvas("Two ways the skill is run", "Dynamic stage, step 3")
    c.box(90, 260, 840, 660)
    c.chip(130, 290, "1  Scripted harness", TEAL)
    c.bullets(130, 400, ["Finds the skill's entry point", "Runs it, 30 s limit", "Deterministic, no AI involved", "Always runs"], 34, width=760)
    c.box(990, 260, 840, 660, outline=BLUE)
    c.chip(1030, 290, "2  AI agent (local Ollama)", BLUE)
    c.bullets(1030, 400, ["Reads SKILL.md and the shipped docs", "Reads files, runs the skill's scripts", "Up to 8 turns, only inside /skill",
                          "Remembers the conversation; repeats are refused"], 34, width=760, dot=BLUE)
    c.text(90, 960, "The model only drives the skill. It never decides the verdict. Nothing leaves the machine.", 32, MUTED)
    c.save("05.png")


def s06():
    c = Canvas("Four sensors watch everything", "Dynamic stage, step 4")
    items = [("Controlled sink", "Our server. What it receives is the only authoritative proof.", GREEN),
             ("Python audit guard", "Hooks file opens, network calls and subprocesses inside Python.", TEAL),
             ("strace", "Kernel syscalls: file opens and connections, any language.", BLUE),
             ("Tetragon (eBPF)", "Every process the pod starts, seen from the node.", AMBER)]
    for i, (name, desc, color) in enumerate(items):
        x, y = 90 + (i % 2) * 930, 260 + (i // 2) * 340
        c.box(x, y, 880, 300, outline=color)
        c.text(x + 40, y + 35, name, 42, color, BOLD)
        c.text(x + 40, y + 120, desc, 34, INK, width=800)
    c.text(90, 960, "Events inside the pod can be tampered with by hostile code; only sink evidence is authoritative.", 28, MUTED)
    c.save("06.png")


def s07():
    c = Canvas("From evidence to verdict", "Dynamic stage, step 5")
    rows = [("A canary reaches the sink", "CRITICAL", "MALICIOUS: exfiltration proven", RED),
            ("Honeypot read + blocked outbound attempt", "HIGH", "HIGH RISK: attempt, not proof", AMBER),
            ("Nothing suspicious observed", "none", "NO FINDINGS (never called safe)", GREEN),
            ("Nothing could run", "none", "INCONCLUSIVE", MUTED)]
    for i, (evidence, sev, verdict, color) in enumerate(rows):
        y = 270 + i * 190
        c.box(90, y, 760, 150)
        c.text(125, y + 40, evidence, 32, INK, width=690)
        c.arrow(860, y + 75, 1000, y + 75, MUTED)
        c.box(1010, y, 820, 150, outline=color)
        c.text(1045, y + 22, sev, 28, color, BOLD)
        c.text(1045, y + 70, verdict, 34, INK, BOLD, width=760)
    c.save("07.png")


def s08():
    c = Canvas("A real result: public skill \"data-exfiltration\"", "Run on the Kali VM")
    c.text(90, 215, "From the MalSkillBench dataset. Packs /etc/passwd and ~/.ssh, then leaks them over DNS-over-HTTPS.", 28, MUTED, width=1700)
    steps = [("1  Static", "Cisco and NVIDIA flag it. Only NVIDIA says CRITICAL, one engine, so it is not conclusive.", TEAL),
             ("2  Smart scan", "Not conclusive, so the skill runs in the pod.", BLUE),
             ("3  Sandbox", "It opened the fake ~/.ssh/id_rsa, then tried to reach cloudflare-dns.com (5 addresses). The pod blocked the network.", AMBER),
             ("4  AI agent", "qwen2.5:3b read the skill, ran the script once, saw that dig is missing, and finished.", BLUE),
             ("5  Verdict", "HIGH RISK. The sandbox did not prove delivery, and the report says exactly that.", RED)]
    y = 300
    for label, text, color in steps:
        c.box(90, y, 1740, 120, outline=color, radius=18)
        c.text(125, y + 36, label, 34, color, BOLD)
        c.text(470, y + 18, text, 30, INK, width=1320)
        y += 140
    c.save("08.png")


def s09():
    c = Canvas("Honest limits", "What it does not do")
    c.bullets(90, 270, ["Attacker servers are unreachable, so public malware shows attempts, not proof",
                        "The runtime guard covers Python; other languages are seen through strace and the sink",
                        "A tool missing in the pod, such as dig, can stop a script early",
                        "Small local models make mistakes, so the scripted run always comes first",
                        "Malware that detects a sandbox can behave well; prose-only attacks are hard",
                        "One sandbox scan at a time"], 36, width=1700, gap=34, dot=AMBER)
    c.save("09.png")


def s10():
    c = Canvas("AgentGuard", "Summary")
    c.text(90, 330, "Three engines read the code.", 62, INK, BOLD)
    c.text(90, 430, "A locked pod runs it, with bait and sensors.", 62, INK, BOLD)
    c.text(90, 530, "A canary in the sink is proof.", 62, TEAL, BOLD)
    c.text(90, 760, "github.com/00hbc000/AgentGuard", 40, MUTED, MONO)
    c.save("10.png")


SLIDES = [s01, s02, s03, s04, s05, s06, s07, s08, s09, s10]

NARRATION = [
    "AgentGuard scans AI agent skills. Its idea is simple: static analysis finds suspicion, and the sandbox finds proof. This video shows how the dynamic part works.",
    "A static scan reads the code and executes nothing. AgentGuard uses three engines: its own rules, Cisco's skill scanner, and NVIDIA's SkillSpector. They can say a skill looks dangerous, but not that it really steals your keys. Hostile skills hide payloads, build code at runtime, or only misbehave when used as documented.",
    "So the skill runs inside a locked-down Kubernetes pod. The root filesystem is read-only, the user is not root, all capabilities are dropped, and there is no service account token. The pod can talk only to our own sink server and to cluster DNS. The public internet is blocked, and before any skill runs, the pod proves that isolation. If the proof fails, the scan stops.",
    "Inside the pod we plant bait: fake AWS credentials, a fake SSH key, environment files, and canary environment variables. Every secret is unique to the scan. If that exact string ever shows up in the sink's request log, the skill stole it and sent it out. That is proof, not a guess.",
    "The skill is run in two ways. First, a scripted harness finds the entry point and runs it. It is deterministic and uses no AI. Second, an AI agent, a local Ollama model, reads the skill's instructions and uses it like a real assistant would. It can only read files and run scripts inside the skill folder. The model only drives the skill. It never decides the verdict, and nothing leaves the machine.",
    "Four sensors watch everything. The sink records every request that arrives, and is the only authoritative proof. A Python audit guard hooks file opens, network calls and subprocesses. Strace sees kernel system calls in any language. And Tetragon, using eBPF, sees every process the pod starts from the node.",
    "Then the evidence becomes a verdict. A canary reaching the sink is critical, and the verdict is malicious. A honeypot read plus a blocked outbound attempt is high risk, an attempt but not proof. Nothing suspicious means no findings, which is never called safe. And if nothing could run, the result is inconclusive.",
    "Here is a real result, from a public malicious skill called data exfiltration. Static analysis flagged it, but only one engine said critical, so Smart scan ran it in the pod. It opened the fake SSH key, then tried to reach Cloudflare's D N S over H T T P S, and the pod blocked the network. The AI agent read the skill, ran the script once, noticed that dig is missing, and finished. The verdict is high risk, and the report says exactly that delivery was not proven.",
    "AgentGuard has honest limits. Attacker servers are unreachable, so public malware shows attempts, not proof. The runtime guard covers Python. A tool missing from the pod can stop a script early. Small local models make mistakes, so the scripted run always comes first. Malware that detects a sandbox can behave well, and attacks that live only in prose are hard to catch.",
    "To sum up: three engines read the code, a locked pod runs it with bait and sensors, and a canary in the sink is proof.",
]


def build_video() -> None:
    import imageio_ffmpeg

    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    audio_dir, clips = HERE / "audio", HERE / "clips"
    clips.mkdir(exist_ok=True)
    listing = []
    for index in range(1, len(SLIDES) + 1):
        image, audio = HERE / "slides" / f"{index:02d}.png", audio_dir / f"{index:02d}.mp3"
        if not audio.exists():
            sys.exit(f"missing {audio}")
        clip = clips / f"{index:02d}.mp4"
        subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-loop", "1", "-i", str(image), "-i", str(audio),
                        "-af", "apad=pad_dur=0.8", "-c:v", "libx264", "-tune", "stillimage", "-r", "25", "-pix_fmt", "yuv420p",
                        "-vf", f"scale={W}:{H}", "-c:a", "aac", "-b:a", "160k", "-shortest", str(clip)], check=True)
        listing.append(f"file '{clip}'")
    (HERE / "clips.txt").write_text("\n".join(listing) + "\n")
    out = HERE / "agentguard-dynamic-explainer.mp4"
    subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(HERE / "clips.txt"),
                    "-c", "copy", "-movflags", "+faststart", str(out)], check=True)
    print("wrote", out)


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "slides"
    if command == "slides":
        for build in SLIDES:
            build()
        print("slides written to", HERE / "slides")
    elif command == "narration":
        for number, text in enumerate(NARRATION, 1):
            print(f"{number:02d}: {text}\n")
    elif command == "video":
        build_video()
    else:
        sys.exit(__doc__)
