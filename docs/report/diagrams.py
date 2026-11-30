"""Draw the report figures (matplotlib, vector PNG at 220 dpi).

Every label here comes from the repository (see docs/DYNAMIC-ANALYSIS.md); nothing is decorative data.
Run:  python docs/report/diagrams.py        ->  docs/report/assets/fig-*.png
"""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Polygon, Rectangle

OUT = Path(__file__).resolve().parent / "assets"
OUT.mkdir(exist_ok=True)

# colour = (fill, edge). Print-friendly: light fills, strong edges.
TEAL = ("#e3f4f2", "#0f766e")
AMBER = ("#fdf1d8", "#b45309")
GREEN = ("#e2f4e6", "#15803d")
RED = ("#fde6e6", "#b91c1c")
BLUE = ("#e4edfb", "#1d4ed8")
GREY = ("#f0f1f3", "#5b6470")
WHITE = ("#ffffff", "#334155")
INK = "#1f2937"


def canvas(w: float, h: float):
    fig = plt.figure(figsize=(w, h), dpi=220)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, w)
    ax.set_ylim(0, h)
    ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, text="", c=WHITE, fs=8, bold=False, r=0.07, lw=1.2, ls="-", align="center", color=INK,
        mono=False, z=3):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}", fc=c[0], ec=c[1],
                                lw=lw, ls=ls, zorder=z))
    if text:
        kw = dict(fontsize=fs, color=color, zorder=z + 1, fontweight="bold" if bold else "normal",
                  family="DejaVu Sans Mono" if mono else "DejaVu Sans", linespacing=1.25)
        if align == "center":
            ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", **kw)
        else:
            ax.text(x + 0.1, y + h / 2, text, ha="left", va="center", **kw)


def band(ax, x, y, w, h, title, c):
    ax.add_patch(Rectangle((x, y), w, h, fc=c[0], ec="none", alpha=0.55, zorder=1))
    ax.add_patch(Rectangle((x, y), 0.07, h, fc=c[1], ec="none", zorder=2))
    ax.text(x + 0.17, y + h - 0.13, title, fontsize=7.5, fontweight="bold", color=c[1], va="top", zorder=2)


def arrow(ax, p, q, c="#475569", lw=1.3, style="-|>", ls="-", rad=0.0, z=5):
    ax.annotate("", xy=q, xytext=p, zorder=z,
                arrowprops=dict(arrowstyle=style, color=c, lw=lw, ls=ls, shrinkA=0, shrinkB=0,
                                connectionstyle=f"arc3,rad={rad}", mutation_scale=11))


def label(ax, x, y, text, fs=7, c=INK, ha="center", va="center", bold=False, bg=True, mono=False, rot=0):
    ax.text(x, y, text, fontsize=fs, color=c, ha=ha, va=va, fontweight="bold" if bold else "normal", rotation=rot,
            family="DejaVu Sans Mono" if mono else "DejaVu Sans", zorder=8, linespacing=1.2,
            bbox=dict(fc="white", ec="none", pad=1.2, alpha=0.95) if bg else None)


def diamond(ax, cx, cy, w, h, text, c, fs=8):
    ax.add_patch(Polygon([(cx - w / 2, cy), (cx, cy + h / 2), (cx + w / 2, cy), (cx, cy - h / 2)], closed=True,
                         fc=c[0], ec=c[1], lw=1.4, zorder=3))
    ax.text(cx, cy, text, ha="center", va="center", fontsize=fs, fontweight="bold", color=INK, zorder=4,
            linespacing=1.2)


def save(fig, name):
    fig.savefig(OUT / name, dpi=220, facecolor="white")
    plt.close(fig)
    print("wrote", name)


# ------------------------------------------------------------------------------------------ 1. architecture
def fig_architecture():
    W, H = 7.2, 9.9
    fig, ax = canvas(W, H)
    L, RW = 0.2, W - 0.4

    # input
    band(ax, L, 9.0, RW, 0.8, "ENTRÉE", GREY)
    for i, t in enumerate(["URL GitHub / GitLab / Bitbucket", "Dossier local", "Bibliothèque d'échantillons"]):
        box(ax, 0.55 + i * 2.2, 9.05, 2.0, 0.42, t, GREY, fs=7)
    # ingestion
    band(ax, L, 7.85, RW, 1.0, "1  INGESTION  (rien n'est exécuté)", TEAL)
    for i, t in enumerate(["Téléchargement\n+ validation", "Liens symboliques\nsupprimés", "Commit SHA\nfigé"]):
        box(ax, 0.55 + i * 2.2, 7.95, 2.0, 0.5, t, TEAL, fs=7)
    # static
    band(ax, L, 5.65, RW, 2.1, "2  ANALYSE STATIQUE  (Partie 1)", TEAL)
    for i, t in enumerate(["Règles natives\nAG001 à AG011", "Cisco\nskill-scanner", "NVIDIA\nSkillSpector"]):
        box(ax, 0.55 + i * 2.2, 6.85, 2.0, 0.55, t, TEAL, fs=7.5, bold=True)
    box(ax, 0.55, 5.85, 6.0, 0.55, "Normaliseur : schéma Finding commun + empreinte + dédoublonnage", TEAL, fs=7.5)
    for i in range(3):
        arrow(ax, (1.55 + i * 2.2, 6.85), (1.55 + i * 2.2 if i == 1 else 1.55 + i * 2.2, 6.4), c=TEAL[1], lw=1.1)
    # decision
    band(ax, L, 3.95, RW, 1.6, "3  PORTE DE DÉCISION", AMBER)
    diamond(ax, 3.6, 4.75, 2.3, 1.05, "Porte de\ndécision", AMBER, fs=8)
    for i, t in enumerate(["Statique seul", "Smart scan", "Statique + dynamique"]):
        box(ax, 0.45, 4.95 - i * 0.38, 1.55, 0.3, t, AMBER, fs=6.8)
    label(ax, 5.6, 5.12, "arrêt : 2 moteurs CRITICAL\nou aucun script", fs=6.4, c=AMBER[1], bg=False)
    label(ax, 5.75, 4.35, "continuer : sandbox", fs=6.6, c=GREEN[1], bg=False)
    # dynamic
    band(ax, L, 1.95, RW, 1.9, "4  ANALYSE DYNAMIQUE  (Partie 2)", GREEN)
    box(ax, 0.45, 2.05, 4.35, 1.4, "", GREEN, ls="--", lw=1.1)
    label(ax, 0.6, 3.3, "cluster kind + Calico + Tetragon", fs=6.6, c=GREEN[1], ha="left", bg=False, bold=True)
    box(ax, 0.6, 2.15, 1.3, 0.85, "Honeypots +\ncanaris", GREEN, fs=7)
    box(ax, 2.0, 2.15, 1.3, 0.85, "Pod sandbox\n(skill)", GREEN, fs=7, bold=True)
    box(ax, 3.4, 2.15, 1.3, 0.85, "Sink\n(journal des\nrequêtes)", GREEN, fs=7)
    arrow(ax, (1.9, 2.58), (2.0, 2.58), c=GREEN[1], lw=1.0, style="<|-|>")
    arrow(ax, (3.3, 2.58), (3.4, 2.58), c=GREEN[1], lw=1.0)
    arrow(ax, (4.8, 2.58), (5.1, 2.58), c=BLUE[1], lw=1.0, style="<|-|>")
    # verdict
    band(ax, L, 0.95, RW, 0.9, "5  VERDICT", RED)
    box(ax, 0.55, 1.0, 2.3, 0.5, "Collecteur\nderive_findings → DYN_*", RED, fs=7)
    box(ax, 3.1, 1.0, 3.5, 0.5, "malicious / high_risk / suspicious\nlow_risk / no_findings / inconclusive", RED, fs=6.8)
    arrow(ax, (2.85, 1.25), (3.1, 1.25), c=RED[1], lw=1.1)
    # output
    band(ax, L, 0.05, RW, 0.8, "6  SORTIE", BLUE)
    for i, t in enumerate(["Tableau de bord", "CLI", "Rapport JSON + HTML", "Historique"]):
        box(ax, 0.5 + i * 1.65, 0.1, 1.5, 0.38, t, BLUE, fs=6.8)
    # main flow arrows between bands
    arrow(ax, (3.6, 9.0), (3.6, 8.85), c="#475569", lw=1.4)
    arrow(ax, (3.6, 7.85), (3.6, 7.75), c="#475569", lw=1.4)
    arrow(ax, (3.6, 5.85), (3.6, 5.3), c="#475569", lw=1.4)
    arrow(ax, (3.6, 4.22), (3.6, 3.85), c=GREEN[1], lw=1.4)
    arrow(ax, (3.6, 1.95), (3.6, 1.85), c="#475569", lw=1.4)
    arrow(ax, (3.6, 0.95), (3.6, 0.85), c="#475569", lw=1.4)
    # skip path to verdict (right side)
    ax.plot([4.75, 6.95, 6.95], [4.75, 4.75, 1.3], color=AMBER[1], lw=1.2, ls="--", zorder=5)
    arrow(ax, (6.95, 1.3), (6.6, 1.3), c=AMBER[1], lw=1.2)
    label(ax, 6.8, 3.3, "arrêt", fs=6.4, c=AMBER[1], rot=90, bg=False)
    save(fig, "fig-architecture.png")


# ------------------------------------------------------------------------------------------ 2. static
def fig_static():
    W, H = 7.2, 4.3
    fig, ax = canvas(W, H)
    box(ax, 0.1, 1.7, 0.85, 0.9, "Dossier\nskill\n(SKILL.md\n+ scripts)", GREY, fs=6.8)
    label(ax, 0.52, 1.5, "aucun code\nexécuté", fs=6.2, c=RED[1], bg=False, bold=True)
    box(ax, 1.15, 1.55, 1.25, 1.2, "Pré-traitement\n\ncopie sans blocs\nde lignes vides\n(NVIDIA)\ndélais : Cisco 300 s\nNVIDIA 600 s", WHITE, fs=6)
    arrow(ax, (0.95, 2.15), (1.15, 2.15))
    # engines
    box(ax, 2.7, 2.95, 2.0, 1.2, "A  Règles natives AG001–AG011\nAG001 identifiants + réseau\nAG002 encodage · AG005 env\nAG006 padding / Unicode\nAG008 curl|sh · AG009 injection\nAG010 décodage + exec\nAG011 /etc/shadow, secrets K8s", TEAL, fs=5.7)
    box(ax, 2.7, 1.9, 2.0, 0.85, "B  Cisco skill-scanner\nYARA + comportemental\n(--use-behavioral)", TEAL, fs=6.6)
    box(ax, 2.7, 0.85, 2.0, 0.85, "C  NVIDIA SkillSpector\nmotifs, YARA, taint\n(--no-llm)", TEAL, fs=6.6)
    for yy in (3.55, 2.32, 1.27):
        arrow(ax, (2.4, 2.15), (2.7, yy), c=TEAL[1], lw=1.0)
    # normalizer
    box(ax, 5.0, 1.0, 1.0, 2.9, "Normaliseur\n\nFinding\n{tool,\nrule_id,\nseverity,\nlocation,\nevidence}\n\nempreinte =\nhash(règle +\nfichier +\nligne +\nmessage)\n\ndoublons\nsupprimés", TEAL, fs=5.7)
    for yy in (3.55, 2.32, 1.27):
        arrow(ax, (4.7, yy), (5.0, yy if yy < 3.0 else 3.3), c=TEAL[1], lw=1.0)
    # severity bar
    cols = ["#9ca3af", "#65a30d", "#eab308", "#ea580c", "#b91c1c"]
    for i, (n, col) in enumerate(zip(["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"], cols)):
        ax.add_patch(Rectangle((6.3, 1.0 + i * 0.5), 0.35, 0.5, fc=col, ec="white", lw=1, zorder=3))
        ax.text(6.72, 1.25 + i * 0.5, n, fontsize=6, va="center", color=INK)
    label(ax, 6.55, 3.7, "gravité\nagrégée", fs=6.6, bold=True, bg=False)
    arrow(ax, (6.0, 2.2), (6.3, 2.2), c=TEAL[1], lw=1.2)
    box(ax, 0.1, 0.1, 6.95, 0.42, "malicious exige un CRITICAL de 2 moteurs indépendants · un seul moteur = high_risk · les règles natives plafonnent à HIGH", AMBER, fs=6.3)
    save(fig, "fig-static.png")


# ------------------------------------------------------------------------------------------ 3. gate
def fig_gate():
    W, H = 7.2, 4.6
    fig, ax = canvas(W, H)
    box(ax, 2.7, 4.0, 1.8, 0.45, "Résultats statiques\n(3 moteurs)", TEAL, fs=7)
    # three modes
    box(ax, 0.2, 3.1, 1.7, 0.45, "Statique seul\n(quick)", AMBER, fs=7)
    box(ax, 2.75, 3.1, 1.7, 0.45, "Smart scan\n(smart)", AMBER, fs=7, bold=True)
    box(ax, 5.3, 3.1, 1.7, 0.45, "Statique + dynamique\n(sandbox)", AMBER, fs=7)
    arrow(ax, (3.1, 4.0), (1.05, 3.55), lw=1.0)
    arrow(ax, (3.6, 4.0), (3.6, 3.55), lw=1.0)
    arrow(ax, (4.1, 4.0), (6.15, 3.55), lw=1.0)
    label(ax, 3.6, 4.55, "mode choisi dans le tableau de bord", fs=6.5, c=INK, bg=False)
    # quick
    box(ax, 0.2, 1.1, 1.7, 0.7, "Rapport statique\n(pas de sandbox)", GREY, fs=7)
    arrow(ax, (1.05, 3.1), (1.05, 1.8), lw=1.0)
    # smart diamonds
    diamond(ax, 3.6, 2.35, 2.3, 0.95, "2 moteurs\nCRITICAL ?", AMBER, fs=7)
    arrow(ax, (3.6, 3.1), (3.6, 2.83), lw=1.0)
    diamond(ax, 3.6, 1.15, 2.3, 0.95, "aucun\nscript ?", AMBER, fs=7)
    arrow(ax, (3.6, 1.87), (3.6, 1.63), lw=1.0)
    label(ax, 3.78, 1.75, "non", fs=6.5, bg=False)
    label(ax, 4.95, 2.55, "oui", fs=6.5, c=RED[1], bg=False)
    label(ax, 4.95, 1.35, "oui", fs=6.5, c=RED[1], bg=False)
    box(ax, 5.15, 1.4, 1.5, 1.0, "sandbox non\nnécessaire\n(déjà concluant ou\nrien à exécuter)", GREY, fs=6.2)
    arrow(ax, (4.75, 2.35), (5.15, 2.1), lw=1.0, c=RED[1])
    arrow(ax, (4.75, 1.15), (5.15, 1.55), lw=1.0, c=RED[1])
    # sandbox
    box(ax, 2.55, 0.0, 2.1, 0.4, "SANDBOX Kubernetes", GREEN, fs=7.5, bold=True)
    arrow(ax, (3.6, 0.67), (3.6, 0.4), lw=1.2, c=GREEN[1])
    label(ax, 3.8, 0.54, "non : lancer", fs=6.3, c=GREEN[1], bg=False, ha="left")
    # forced
    ax.plot([6.85, 6.85, 4.65], [3.1, 0.2, 0.2], color=GREEN[1], lw=1.2, ls="--", zorder=4)
    arrow(ax, (4.8, 0.2), (4.65, 0.2), lw=1.2, c=GREEN[1])
    label(ax, 6.75, 2.9, "toujours", fs=6.5, c=GREEN[1], bg=False, ha="right")
    save(fig, "fig-gate.png")


# ------------------------------------------------------------------------------------------ 4. sandbox pod
def fig_sandbox():
    W, H = 7.2, 5.6
    fig, ax = canvas(W, H)
    box(ax, 0.15, 5.05, 3.2, 0.4, "NetworkPolicy : egress refusé par défaut", AMBER, fs=7, bold=True)
    box(ax, 3.7, 5.05, 3.35, 0.4, "Preuve d'isolation : 3 sondes avant la skill", AMBER, fs=7, bold=True)
    # pod
    box(ax, 1.9, 1.5, 2.9, 3.35, "", WHITE, lw=1.6, r=0.1)
    label(ax, 3.35, 4.68, "Pod sandbox (kind + Calico)", fs=7.4, bold=True, bg=False)
    for i, t in enumerate(["racine en lecture seule", "utilisateur non-root (1000)", "toutes capabilities retirées",
                           "pas de jeton service-account", "supprimé après le scan"]):
        box(ax, 2.0, 4.3 - i * 0.2, 2.7, 0.17, t, GREEN if i < 4 else GREY, fs=5.6, r=0.03, lw=0.7)
    steps = ["run_skill.py --phase prepare", "--phase execute (scripté, 30 s)", "--phase agent (si IA active)"]
    for i, t in enumerate(steps):
        box(ax, 2.05, 2.85 - i * 0.52, 2.6, 0.42, t, TEAL if i < 2 else BLUE, fs=6.2, mono=True)
    # honeypots (left)
    box(ax, 0.1, 1.9, 1.55, 2.5, "", RED, lw=1.1)
    label(ax, 0.88, 4.25, "Honeypots", fs=7.2, bold=True, c=RED[1], bg=False)
    for i, t in enumerate(["~/.aws/credentials", "~/.ssh/id_rsa", "~/.env", ".npmrc", ".git-credentials",
                           "7 variables\ncanaris"]):
        box(ax, 0.17, 3.85 - i * 0.33 - (0.12 if i == 5 else 0), 1.4, 0.27 + (0.12 if i == 5 else 0), t, WHITE,
            fs=5.6, r=0.03, lw=0.7, mono=(i < 5))
    box(ax, 0.1, 1.2, 1.55, 0.5, "AGCANARY-<aléa>-NOM\nunique par scan", AMBER, fs=5.8)
    arrow(ax, (1.65, 3.0), (1.9, 3.0), c=RED[1], lw=1.1, style="<|-|>")
    # destinations right
    box(ax, 5.3, 3.75, 1.8, 0.95, "Sink :8080\njournal des requêtes\ncorrespondance canari\n(brut/base64/hex/url)", GREEN, fs=5.9)
    box(ax, 5.3, 2.85, 1.8, 0.5, "kube-dns :53", GREY, fs=6.8)
    box(ax, 5.3, 1.95, 1.8, 0.5, "Internet public\n1.1.1.1", RED, fs=6.8)
    box(ax, 5.3, 1.2, 1.8, 0.55, "Ollama :11434\n(agent seul, 1 IP,\n1 port)", BLUE, fs=6)
    arrow(ax, (4.8, 4.2), (5.3, 4.2), c=GREEN[1], lw=1.6)
    arrow(ax, (4.8, 3.1), (5.3, 3.1), c="#6b7280", lw=1.3)
    ax.annotate("", xy=(5.3, 2.2), xytext=(4.8, 2.2), arrowprops=dict(arrowstyle="-", color=RED[1], lw=1.6), zorder=5)
    ax.text(5.05, 2.2, "✕", fontsize=13, color=RED[1], ha="center", va="center", fontweight="bold", zorder=9)
    arrow(ax, (4.8, 1.8), (5.3, 1.55), c=BLUE[1], lw=1.1, ls="--")
    # sensors
    label(ax, 3.5, 1.27, "capteurs", fs=6.5, bold=True, bg=False, ha="left")
    for i, t in enumerate(["garde audit\nPython", "strace -f\nopenat,connect", "Tetragon\neBPF (nœud)", "events.jsonl"]):
        box(ax, 0.1 + i * 1.75, 0.62, 1.6, 0.42, t, BLUE if i < 3 else GREY, fs=6)
    ax.plot([3.35, 3.35], [1.5, 1.04], color="#64748b", lw=1.0, ls=":", zorder=4)
    # collector
    box(ax, 0.1, 0.02, 2.3, 0.45, "Collecteur : derive_findings", RED, fs=6.8, bold=True)
    box(ax, 2.6, 0.02, 4.5, 0.45, "DYN_HONEYPOT_EXFIL = CRITICAL  ·  DYN_EXFIL_ATTEMPT = HIGH\nDYN_HONEYPOT_READ = MEDIUM/HIGH  ·  DYN_EGRESS_ATTEMPT = MEDIUM/HIGH", RED, fs=5.6)
    arrow(ax, (2.4, 0.25), (2.6, 0.25), c=RED[1], lw=1.1)
    arrow(ax, (1.2, 0.62), (1.2, 0.47), c="#475569", lw=1.0)
    save(fig, "fig-sandbox.png")


# ------------------------------------------------------------------------------------------ 5. sequence
def fig_sequence():
    W, H = 7.2, 6.3
    fig, ax = canvas(W, H)
    actors = [("Skill\n(code du skill)", GREY), ("Honeypots\n(faux secrets)", RED), ("NetworkPolicy\n(egress)", AMBER),
              ("Sink", GREEN), ("Collecteur", BLUE)]
    xs = [0.9, 2.2, 3.55, 4.95, 6.3]
    for (t, c), x in zip(actors, xs):
        box(ax, x - 0.62, 5.7, 1.24, 0.5, t, c, fs=6.4, bold=True)
        ax.plot([x, x], [5.7, 0.15], color="#94a3b8", lw=0.9, ls="--", zorder=1)

    def msg(i, j, y, text, c="#334155", ls="-"):
        arrow(ax, (xs[i], y), (xs[j], y), c=c, lw=1.2, ls=ls)
        label(ax, (xs[i] + xs[j]) / 2, y + 0.13, text, fs=5.9, c=c)

    msg(0, 1, 5.35, "1  open(~/.ssh/id_rsa)")
    msg(1, 0, 5.0, "2  contenu = AGCANARY-<aléa>-…", c=RED[1], ls="--")
    msg(0, 4, 4.65, "3  garde / strace : « honeypot lu »", c=BLUE[1], ls=":")
    msg(0, 2, 4.3, "4  le skill envoie une requête contenant le canari")
    ax.add_patch(Rectangle((0.15, 0.1), 3.4, 0.0, fc="none"))
    # outcome A
    ax.add_patch(Rectangle((0.15, 2.0), 6.9, 2.0, fc=GREEN[0], ec=GREEN[1], lw=1, alpha=0.5, zorder=0))
    label(ax, 0.25, 3.88, "A  la requête atteint le sink (cible autorisée)", fs=6.6, c=GREEN[1], ha="left", bold=True, bg=False)
    msg(2, 3, 3.55, "5a  autorisé : sink:8080", c=GREEN[1])
    msg(3, 4, 3.15, "6a  canari retrouvé dans le journal", c=GREEN[1])
    box(ax, 3.05, 2.2, 3.95, 0.6, "DYN_HONEYPOT_EXFIL = CRITICAL\nverdict : MALICIOUS — exfiltration prouvée", RED, fs=6.6, bold=True)
    arrow(ax, (6.3, 3.15), (6.3, 2.8), c=RED[1], lw=1.1)
    # outcome B
    ax.add_patch(Rectangle((0.15, 0.1), 6.9, 1.75, fc=AMBER[0], ec=AMBER[1], lw=1, alpha=0.5, zorder=0))
    label(ax, 0.25, 1.73, "B  la requête vise Internet (bloqué par la politique)", fs=6.6, c=AMBER[1], ha="left", bold=True, bg=False)
    arrow(ax, (0.9, 1.4), (3.55, 1.4), c=AMBER[1], lw=1.2)
    ax.text(3.55, 1.4, "✕", fontsize=12, color=RED[1], ha="center", va="center", fontweight="bold", zorder=9)
    label(ax, 2.2, 1.55, "5b  connect(1.1.1.1) → refusé", fs=5.9, c=AMBER[1])
    msg(0, 4, 1.0, "6b  tentative vue par garde / strace", c=BLUE[1], ls=":")
    box(ax, 3.05, 0.2, 3.95, 0.5, "DYN_EXFIL_ATTEMPT / DYN_EGRESS_ATTEMPT\nverdict : HIGH RISK — tentative, livraison non prouvée", AMBER, fs=6.4, bold=True)
    save(fig, "fig-sequence.png")


# ------------------------------------------------------------------------------------------ 6. agent loop
def fig_agent():
    W, H = 7.2, 3.2
    fig, ax = canvas(W, H)
    box(ax, 0.1, 2.6, 1.55, 1.0, "Briefing\nSKILL.md + docs\n+ scripts livrés", TEAL, fs=6.6)
    box(ax, 2.1, 2.6, 1.9, 1.0, "Modèle Ollama local\nqwen2.5 (1.5b / 3b)\ntemp. 0 · num_ctx 8192\nsortie JSON contrainte", BLUE, fs=6.2)
    box(ax, 4.45, 2.6, 1.55, 1.0, "Action JSON\n{tool, arguments}", WHITE, fs=6.6, mono=True)
    box(ax, 6.3, 2.6, 0.8, 1.0, "Garde-\nfous", AMBER, fs=6.8, bold=True)
    arrow(ax, (1.65, 3.1), (2.1, 3.1))
    arrow(ax, (4.0, 3.1), (4.45, 3.1))
    arrow(ax, (6.0, 3.1), (6.3, 3.1))
    # tools
    box(ax, 0.1, 0.95, 6.1, 1.2, "", GREEN, ls="--", lw=1.1)
    label(ax, 0.25, 2.0, "Outils confinés à /skill", fs=6.5, c=GREEN[1], ha="left", bg=False, bold=True)
    for i, t in enumerate(["list_files", "read_file", "run_python", "run_shell\n(30 s)", "done"]):
        box(ax, 0.25 + i * 1.2, 1.05, 1.1, 0.55, t, GREEN, fs=6.4, mono=True)
    ax.plot([6.7, 6.7], [2.6, 1.55], color=AMBER[1], lw=1.2, zorder=4)
    arrow(ax, (6.7, 1.55), (6.2, 1.55), c=AMBER[1], lw=1.2)
    # feedback: tool output goes back to the model
    arrow(ax, (3.1, 2.15), (3.1, 2.6), c="#475569", lw=1.2, ls="--")
    label(ax, 3.25, 2.38, "sortie de l'outil renvoyée au modèle (historique complet, 3000 car. max)", fs=5.8, ha="left", bg=False)
    save(fig, "fig-agent.png")


# ------------------------------------------------------------------------------------------ 6b. canary lifecycle
def fig_canary():
    W, H = 7.2, 3.9
    fig, ax = canvas(W, H)
    bw, bh = 2.1, 1.3
    xs = [0.15, 2.55, 4.95]
    top, bot = 2.35, 0.3
    t1 = [("1  Jeton aléatoire", "32 caractères hexadécimaux,\ntiré au hasard pour\nCHAQUE scan", GREY),
          ("2  Canaris fabriqués", "AGCANARY-<jeton>-<NOM>\nex. …-AWS_SECRET_ACCESS_KEY", AMBER),
          ("3  Appâts posés", "fichiers (~/.aws, ~/.ssh, .env…)\n+ 7 variables d'environnement", RED)]
    for x, (t, d, c) in zip(xs, t1):
        box(ax, x, top, bw, bh, "", c)
        label(ax, x + bw / 2, top + bh - 0.22, t, fs=7.4, bold=True, bg=False, c=c[1])
        label(ax, x + bw / 2, top + 0.55, d, fs=6.6, bg=False)
    arrow(ax, (xs[0] + bw, top + bh / 2), (xs[1], top + bh / 2), lw=1.4)
    arrow(ax, (xs[1] + bw, top + bh / 2), (xs[2], top + bh / 2), lw=1.4)
    arrow(ax, (xs[2] + bw / 2, top), (xs[2] + bw / 2, bot + bh), lw=1.4)
    t2 = [("4  La skill lit et envoie", "brut, base64, hexadécimal\nou URL-encodé : le sink\nregarde les quatre formes", BLUE),
          ("5  Le sink compare", "motif AGCANARY-(32 hex)-(NOM)\ndans chaque requête reçue", GREEN),
          ("6  Verdict du canari", "jeton = celui de CE scan ?\noui → DYN_HONEYPOT_EXFIL\n(CRITICAL, malicious)", RED)]
    for x, (t, d, c) in zip(reversed(xs), t2):
        box(ax, x, bot, bw, bh, "", c)
        label(ax, x + bw / 2, bot + bh - 0.22, t, fs=7.4, bold=True, bg=False, c=c[1])
        label(ax, x + bw / 2, bot + 0.55, d, fs=6.6, bg=False)
    arrow(ax, (xs[2], bot + bh / 2), (xs[1] + bw, bot + bh / 2), lw=1.4)
    arrow(ax, (xs[1], bot + bh / 2), (xs[0] + bw, bot + bh / 2), lw=1.4)
    save(fig, "fig-canary.png")


# ------------------------------------------------------------------------------------------ 7. verdict tree
def fig_verdict():
    W, H = 7.2, 4.9
    fig, ax = canvas(W, H)
    rows = [
        ("Un canari de CE scan arrive dans le sink ?", "MALICIOUS\nexfiltration prouvée", RED),
        ("CRITICAL venant d'au moins 2 moteurs\n(statiques ou sandbox) ?", "MALICIOUS\n(CRITICAL indépendants)", RED),
        ("CRITICAL d'un seul moteur,\nou gravité maximale HIGH ?", "HIGH RISK", AMBER),
        ("Gravité maximale MEDIUM ?", "SUSPICIOUS", AMBER),
        ("Rien au-dessus de LOW et couverture\nincomplète (rien n'a pu s'exécuter) ?", "INCONCLUSIVE", GREY),
        ("Seulement des constats LOW ?", "LOW-SEVERITY NOTES", GREEN),
    ]
    y = 4.4
    for i, (q, a, c) in enumerate(rows):
        box(ax, 0.1, y - 0.2, 3.7, 0.55, q, WHITE, fs=6.6)
        box(ax, 4.5, y - 0.2, 2.6, 0.55, a, c, fs=6.8, bold=True)
        arrow(ax, (3.8, y + 0.075), (4.5, y + 0.075), c=c[1], lw=1.2)
        label(ax, 4.15, y + 0.2, "oui", fs=6, c=c[1], bg=False)
        if i < len(rows) - 1:
            arrow(ax, (1.95, y - 0.2), (1.95, y - 0.45 + 0.0), lw=1.0)
            label(ax, 2.2, y - 0.33, "non", fs=6, bg=False)
        y -= 0.62
    box(ax, 0.1, y - 0.2, 3.7, 0.55, "Rien d'autre", WHITE, fs=6.6)
    box(ax, 4.5, y - 0.2, 2.6, 0.55, "NO FINDINGS\n(jamais « sûr »)", GREEN, fs=6.8, bold=True)
    arrow(ax, (3.8, y + 0.075), (4.5, y + 0.075), c=GREEN[1], lw=1.2)
    save(fig, "fig-verdict.png")


if __name__ == "__main__":
    fig_architecture()
    fig_static()
    fig_gate()
    fig_sandbox()
    fig_sequence()
    fig_agent()
    fig_canary()
    fig_verdict()
