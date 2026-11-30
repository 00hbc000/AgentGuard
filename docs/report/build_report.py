#!/usr/bin/env python3
"""Build the project report (PDF, French).

    python docs/report/diagrams.py        # figures  -> docs/report/assets/
    python docs/report/build_report.py    # report   -> docs/report/AgentGuard-Rapport.pdf

Screenshots: drop PNG/JPG files into docs/report/screens/ using the names listed in the report
(annex "Captures à fournir"); the next build embeds them. Missing ones show a labelled placeholder.
Needs: pip install reportlab pillow matplotlib
"""
from __future__ import annotations

import hashlib
import re
import sys
import textwrap
from pathlib import Path

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Flowable, Frame, Image, KeepTogether, NextPageTemplate,
                                PageBreak, PageTemplate, Paragraph, Preformatted, Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ASSETS = HERE / "assets"
SCREENS = HERE / "screens"
OUT = HERE / "AgentGuard-Rapport.pdf"

# ----------------------------------------------------------------------------------------------- fonts
def _find_font(file: str) -> str:
    """System DejaVu first (Kali: fonts-dejavu-core), else the copy bundled with matplotlib."""
    for d in (Path("/usr/share/fonts/truetype/dejavu"), Path("/usr/share/fonts/dejavu"), Path("/usr/share/fonts/TTF")):
        if (d / file).exists():
            return str(d / file)
    import matplotlib
    return str(Path(matplotlib.get_data_path()) / "fonts" / "ttf" / file)


for name, file in (("DV", "DejaVuSans.ttf"), ("DV-B", "DejaVuSans-Bold.ttf"), ("DV-I", "DejaVuSans-Oblique.ttf"),
                   ("DV-BI", "DejaVuSans-BoldOblique.ttf"), ("DVM", "DejaVuSansMono.ttf"),
                   ("DVM-B", "DejaVuSansMono-Bold.ttf")):
    pdfmetrics.registerFont(TTFont(name, _find_font(file)))
pdfmetrics.registerFontFamily("DV", normal="DV", bold="DV-B", italic="DV-I", boldItalic="DV-BI")
pdfmetrics.registerFontFamily("DVM", normal="DVM", bold="DVM-B", italic="DVM", boldItalic="DVM-B")

NAVY = colors.HexColor("#17315c")
TEAL = colors.HexColor("#0f766e")
GREY = colors.HexColor("#5b6470")
LIGHT = colors.HexColor("#eef2f7")
RULE = colors.HexColor("#c9d1dc")
INK = colors.HexColor("#1f2937")

W, H = A4
LM = RM = 2.2 * cm
TM, BM = 2.3 * cm, 2.2 * cm
TEXT_W = W - LM - RM

S = {
    "body": ParagraphStyle("body", fontName="DV", fontSize=9.4, leading=14.2, alignment=TA_JUSTIFY, textColor=INK,
                           spaceAfter=6),
    "h1": ParagraphStyle("h1", fontName="DV-B", fontSize=17, leading=21, textColor=NAVY, spaceBefore=0, spaceAfter=12),
    "h2": ParagraphStyle("h2", fontName="DV-B", fontSize=12, leading=16, textColor=TEAL, spaceBefore=12, spaceAfter=5, keepWithNext=1),
    "lead": ParagraphStyle("lead", fontName="DV", fontSize=9.4, leading=14.2, alignment=TA_JUSTIFY, textColor=INK, spaceAfter=6, keepWithNext=1),
    "h2n": ParagraphStyle("h2n", fontName="DV-B", fontSize=12, leading=16, textColor=TEAL, spaceBefore=12, spaceAfter=5),
    "h3": ParagraphStyle("h3", fontName="DV-B", fontSize=10, leading=14, textColor=NAVY, spaceBefore=8, spaceAfter=3, keepWithNext=1),
    "bullet": ParagraphStyle("bullet", fontName="DV", fontSize=9.4, leading=14, alignment=TA_LEFT, textColor=INK,
                             leftIndent=14, bulletIndent=3, spaceAfter=2.5),
    "cap": ParagraphStyle("cap", fontName="DV-I", fontSize=8.2, leading=11, alignment=TA_CENTER, textColor=GREY,
                          spaceBefore=3, spaceAfter=10),
    "cell": ParagraphStyle("cell", fontName="DV", fontSize=7.9, leading=10.4, textColor=INK, alignment=TA_LEFT),
    "cellh": ParagraphStyle("cellh", fontName="DV-B", fontSize=7.9, leading=10.4, textColor=colors.white),
    "code": ParagraphStyle("code", fontName="DVM", fontSize=6.6, leading=8.4, textColor=INK),
    "note": ParagraphStyle("note", fontName="DV", fontSize=8.8, leading=13, textColor=INK, alignment=TA_LEFT),
    "title": ParagraphStyle("title", fontName="DV-B", fontSize=18, leading=22, textColor=NAVY, alignment=TA_LEFT,
                            spaceAfter=14),
}
TOC1 = ParagraphStyle("toc1", fontName="DV-B", fontSize=9.6, leading=15, leftIndent=0, spaceBefore=4, textColor=NAVY)
TOC2 = ParagraphStyle("toc2", fontName="DV", fontSize=8.8, leading=12.5, leftIndent=16, textColor=INK)
LOF = ParagraphStyle("lof", fontName="DV", fontSize=8.8, leading=13, leftIndent=0, textColor=INK)


def esc(t: str) -> str:
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ----------------------------------------------------------------------------------------------- flowables
class Toc(TableOfContents):
    def notify(self, kind, stuff):  # also accept figure entries on a second instance
        if kind == self.kind:
            self.addEntry(*stuff)


class Doc(BaseDocTemplate):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._n = 0

    def afterFlowable(self, fl):
        if isinstance(fl, Paragraph):
            name = fl.style.name
            if name in ("h1", "h2"):
                key = "sec" + hashlib.md5(fl.getPlainText().encode()).hexdigest()[:10]
                self.canv.bookmarkPage(key)
                self.notify("TOCEntry", (0 if name == "h1" else 1, fl.getPlainText(), self.page, key))
            elif name == "cap" and getattr(fl, "_fig", False):
                key = "fig" + hashlib.md5(fl.getPlainText().encode()).hexdigest()[:10]
                self.canv.bookmarkPage(key)
                self.notify("LOFEntry", (0, fl.getPlainText(), self.page, key))


class Placeholder(Flowable):
    def __init__(self, width, height, title, lines):
        super().__init__()
        self.width, self.height, self.title, self.lines = width, height, title, lines

    def wrap(self, aw, ah):
        return self.width, self.height

    def draw(self):
        c = self.canv
        c.setStrokeColor(colors.HexColor("#b45309"))
        c.setFillColor(colors.HexColor("#fff8eb"))
        c.setDash(4, 3)
        c.setLineWidth(1)
        c.roundRect(0, 0, self.width, self.height, 6, stroke=1, fill=1)
        c.setDash()
        c.setFillColor(colors.HexColor("#b45309"))
        c.setFont("DV-B", 9)
        c.drawCentredString(self.width / 2, self.height / 2 + 14, "CAPTURE À INSÉRER")
        c.setFillColor(INK)
        c.setFont("DVM", 8)
        c.drawCentredString(self.width / 2, self.height / 2, self.title)
        c.setFont("DV", 7.6)
        y = self.height / 2 - 14
        for ln in self.lines:
            c.drawCentredString(self.width / 2, y, ln)
            y -= 10


# ----------------------------------------------------------------------------------------------- content helpers
story: list = []
fig_no = [0]


def P(t, style="body"):
    story.append(Paragraph(t, S[style]))


def H1(t):
    story.append(PageBreak())
    story.append(Paragraph(t, S["h1"]))


def H2(t):
    story.append(CondPageBreak(3.2 * cm))
    story.append(Paragraph(t, S["h2"]))


def H3(t):
    story.append(CondPageBreak(2.4 * cm))
    story.append(Paragraph(t, S["h3"]))


def B(items):
    for it in items:
        story.append(Paragraph(it, S["bullet"], bulletText="•"))
    story.append(Spacer(1, 4))


def N(items):
    for i, it in enumerate(items, 1):
        story.append(Paragraph(it, S["bullet"], bulletText=f"{i}."))
    story.append(Spacer(1, 4))


def note(t, c=TEAL):
    tb = Table([[Paragraph(t, S["note"])]], colWidths=[TEXT_W])
    tb.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), LIGHT), ("LINEBEFORE", (0, 0), (0, -1), 3, c),
                            ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                            ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    story.append(tb)
    story.append(Spacer(1, 8))


def table(rows, widths, head=True, zebra=True, font=None):
    data = []
    for i, r in enumerate(rows):
        st = S["cellh"] if (head and i == 0) else S["cell"]
        data.append([Paragraph(str(c), st) for c in r])
    tb = Table(data, colWidths=[w * TEXT_W for w in widths], repeatRows=1 if head else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.4, RULE),
             ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
             ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if head:
        style.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
    if zebra:
        for i in range(1 if head else 0, len(rows)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), LIGHT))
    tb.setStyle(TableStyle(style))
    story.append(KeepTogether([tb]) if len(rows) <= 12 else tb)
    story.append(Spacer(1, 4))


def tcap(t):
    story.append(Paragraph(t, S["cap"]))


def _codebox(text):
    tb = Table([[Preformatted(text, S["code"])]], colWidths=[TEXT_W])
    tb.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f6f8fa")),
                            ("BOX", (0, 0), (-1, -1), 0.5, RULE), ("LEFTPADDING", (0, 0), (-1, -1), 6),
                            ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    return tb


def _wrap(text, width=104):
    out = []
    for ln in text.rstrip("\n").split("\n"):
        if len(ln) <= width:
            out.append(ln)
            continue
        indent = len(ln) - len(ln.lstrip())
        out.extend(textwrap.wrap(ln, width, subsequent_indent=" " * (indent + 4), break_long_words=False,
                                 break_on_hyphens=False, replace_whitespace=False, drop_whitespace=False))
    return out


def code(text, title=None):
    lines = _wrap(text)
    step = 42
    boxes = [_codebox("\n".join(lines[i:i + step])) for i in range(0, len(lines), step)]
    if len(boxes) == 1:
        story.append(KeepTogether(boxes))
    else:
        story.extend(boxes)
    story.append(Paragraph(title, S["cap"]) if title else Spacer(1, 6))


def _trim(path: Path) -> Path:
    """Crop the white margin of a figure so it fills the page width."""
    im = PILImage.open(path).convert("RGB")
    bg = PILImage.new("RGB", im.size, (255, 255, 255))
    from PIL import ImageChops
    box = ImageChops.difference(im, bg).getbbox()
    if box:
        pad = 12
        box = (max(box[0] - pad, 0), max(box[1] - pad, 0), min(box[2] + pad, im.width), min(box[3] + pad, im.height))
        im = im.crop(box)
    out = path.with_name(path.stem + ".trim.png")
    im.save(out)
    return out


def _keep_heading_with(height):
    """If the last flowable is a heading, move it onto the next page together with the figure that follows."""
    if story and isinstance(story[-1], Paragraph) and story[-1].style.name in ("h2", "h3"):
        head = story.pop()
        if story and isinstance(story[-1], CondPageBreak):
            story.pop()
        story.append(CondPageBreak(height + 1.2 * cm))
        story.append(head)


def fig(name, caption, width=1.0, maxh=21.5 * cm):
    fig_no[0] += 1
    p = _trim(ASSETS / name)
    iw, ih = PILImage.open(p).size
    w = TEXT_W * width
    h = w * ih / iw
    if h > maxh:
        w, h = w * maxh / h, maxh
    img = Image(str(p), width=w, height=h)
    cap = Paragraph(f"<b>Figure {fig_no[0]}</b> — {caption}", S["cap"])
    cap._fig = True
    _keep_heading_with(h + 1.6 * cm)
    story.append(KeepTogether([img, cap]))


def shot(file, caption, what, section_hint="", width=1.0, height=6.2 * cm):
    """Screenshot slot: embeds docs/report/screens/<file> when present, else a labelled placeholder."""
    fig_no[0] += 1
    path = None
    for ext in ("", ".png", ".jpg", ".jpeg"):
        cand = SCREENS / (file if file.lower().endswith((".png", ".jpg", ".jpeg")) else file + ext)
        if cand.exists():
            path = cand
            break
    if path:
        iw, ih = PILImage.open(path).size
        w = TEXT_W * width
        h = w * ih / iw
        maxh = 17 * cm
        if h > maxh:
            w, h = w * maxh / h, maxh
        body = Image(str(path), width=w, height=h)
    else:
        words = re.findall(r".{1,92}(?:\s|$)", what)
        body = Placeholder(TEXT_W * width, height, file, [x.strip() for x in words][:3])
    cap = Paragraph(f"<b>Figure {fig_no[0]}</b> — {caption}", S["cap"])
    cap._fig = True
    _keep_heading_with((body.height if hasattr(body, "height") else height) + 1.6 * cm)
    story.append(KeepTogether([body, cap]))


SHOTS = []  # (file, caption, where used)


def need(file, what, where):
    SHOTS.append((file, what, where))


# ----------------------------------------------------------------------------------------------- repo excerpts
def excerpt(path, start=None, end=None, strip_docstring=False):
    txt = (ROOT / path).read_text(encoding="utf-8")
    if start:
        i = txt.index(start)
        txt = txt[i:]
    if end:
        j = txt.index(end)
        txt = txt[:j]
    return txt


def build_content():
    # ------------------------------------------------------------------ résumé
    story.append(Paragraph("Résumé", S["title"]))
    P("Les agents d'intelligence artificielle étendent leurs capacités grâce à des <i>skills</i> : un dossier contenant un "
      "fichier <font name='DVM'>SKILL.md</font> (des instructions en langage naturel) et, souvent, des scripts. L'agent "
      "lit ces instructions puis exécute les scripts avec les droits de l'utilisateur. Une skill malveillante peut donc "
      "voler des clés SSH ou des identifiants cloud, exfiltrer des données, s'installer durablement ou détourner l'agent "
      "par injection de prompt.")
    P("Ce projet présente <b>AgentGuard</b>, un scanner de skills d'agents IA construit pour Kali Linux. Il combine "
      "<b>deux parties complémentaires</b>. La <b>Partie 1 (analyse statique)</b> lit le code sans jamais l'exécuter avec "
      "trois moteurs : les règles natives AG001 à AG011 écrites pour ce projet, Cisco skill-scanner et NVIDIA SkillSpector. "
      "La <b>Partie 2 (analyse dynamique)</b> exécute la skill dans un pod Kubernetes verrouillé (kind, Calico, Tetragon) "
      "contenant de faux secrets uniques par scan, les <i>canaris</i>, et plusieurs capteurs. Un agent LLM local (Ollama) "
      "peut en plus utiliser la skill comme le ferait un assistant.")
    P("L'idée directrice tient en une phrase : <b>l'analyse statique trouve des soupçons ; le bac à sable trouve la "
      "preuve</b>. Un canari retrouvé dans le journal du serveur « sink » prouve l'exfiltration ; une simple tentative "
      "bloquée est rapportée comme telle, sans surévaluer. Un tableau de bord web, une interface en ligne de commande et "
      "des rapports JSON et HTML complètent l'outil. Le projet compte 176 tests automatisés et une vérification "
      "d'acceptation sur un cluster réel.")
    P("<b>Mots-clés :</b> sécurité des agents IA, skills, analyse statique, analyse dynamique, bac à sable, Kubernetes, "
      "NetworkPolicy, honeypots, canary tokens, Tetragon, eBPF, LLM local.")
    story.append(Spacer(1, 8))
    story.append(Paragraph("Abstract", S["h2n"]))
    P("AI agent <i>skills</i> (a SKILL.md file plus scripts) run with the user's privileges, so a malicious skill can steal "
      "credentials or exfiltrate data. AgentGuard is a Kali-based scanner with two parts: a static stage that never "
      "executes the skill (native rules AG001–AG011, Cisco skill-scanner, NVIDIA SkillSpector) and a dynamic stage that "
      "runs it in a locked-down Kubernetes pod with per-scan canary secrets, kernel-level sensors and an optional local LLM "
      "agent. Static analysis yields suspicion; a canary observed in the sink's log yields proof. The tool ships a "
      "dashboard, a CLI, JSON/HTML reports and 176 automated tests.")

    # ------------------------------------------------------------------ 1 intro
    H1("1. Introduction")
    story.append(Paragraph("1.1 Contexte", S["h2"]))
    P("Un assistant de programmation moderne ne se limite plus à générer du texte : il lit des fichiers, lance des commandes "
      "et appelle des outils. Pour l'enrichir, on lui ajoute des <i>skills</i>, de petits paquets que l'on télécharge "
      "souvent depuis un dépôt public. Une skill se compose d'un fichier <font name='DVM'>SKILL.md</font>, avec un en-tête "
      "(<i>front matter</i>) qui la décrit et des instructions en langage naturel, et éventuellement de scripts Python ou "
      "shell. Quand l'utilisateur installe la skill, l'agent suit ses instructions et exécute ses scripts <b>avec les "
      "droits de l'utilisateur</b> : accès à <font name='DVM'>~/.ssh</font>, aux fichiers <font name='DVM'>.env</font>, aux "
      "jetons cloud et au réseau.")
    P("Cette surface d'attaque est nouvelle. Le texte de la skill est lu par un modèle, donc il peut contenir une injection "
      "de prompt ; ses scripts sont exécutés, donc ils peuvent contenir un programme malveillant. Les comportements "
      "malveillants observés dans les jeux de données publics se rangent en six familles : exfiltration de données, vol "
      "d'identifiants, exécution de code à distance, livraison de logiciel malveillant, persistance et <i>reverse shell</i>.")
    story.append(Paragraph("1.2 Problématique", S["h2"]))
    P("Un analyseur statique lit le code sans l'exécuter. Il est rapide et sans danger, mais il ne peut dire que « ceci "
      "ressemble à un vol de clés », jamais « ceci vole réellement des clés ». Les skills hostiles exploitent cette limite : "
      "charge utile cachée derrière des milliers de lignes vides, texte encodé en base64, code construit à l'exécution, "
      "comportement déclenché seulement quand la skill est utilisée de la manière décrite dans ses instructions. À l'inverse, "
      "les analyseurs produisent aussi des faux positifs sur des skills bénignes volumineuses. La question du projet est "
      "donc : <b>comment passer du soupçon à la preuve, sans mettre en danger la machine qui analyse ?</b>")
    story.append(Paragraph("1.3 Objectifs", S["h2"]))
    B(["<b>Partie 1 :</b> une analyse statique qui ne lance jamais le code, avec trois moteurs indépendants dont les "
       "résultats sont ramenés à un schéma commun.",
       "<b>Partie 2 :</b> une analyse dynamique dans un bac à sable Kubernetes isolé, avec des appâts (honeypots, "
       "canaris) et des capteurs, capable de <i>prouver</i> une exfiltration.",
       "Un <b>agent LLM local</b>, visible dans le tableau de bord, qui utilise la skill comme un assistant pour atteindre "
       "les comportements qu'un script de test ne déclenche pas.",
       "Un <b>verdict honnête</b> : il distingue la preuve de la tentative, ne dit jamais « sûr » quand il n'a rien trouvé "
       "et signale ce qui n'a pas pu être exécuté.",
       "Un outil <b>utilisable</b> : tableau de bord, ligne de commande, rapports téléchargeables, historique, "
       "procédure de démonstration et tests automatisés."])
    story.append(Paragraph("1.4 Démarche et outils", S["h2"]))
    P("Le développement a été mené par itérations : écriture d'une fonctionnalité, test automatisé, exécution sur la "
      "machine Kali de l'équipe (VM avec cluster kind réel), puis correction à partir des rapports observés. Les "
      "résultats cités au chapitre 8 viennent de ces exécutions. Le code a été écrit avec l'assistance d'un agent de "
      "programmation basé sur l'IA ; l'équipe a exécuté, testé et validé le résultat sur sa propre machine.")
    story.append(Paragraph("1.5 Organisation du rapport", S["h2"]))
    P("Le chapitre 2 situe le projet par rapport aux outils existants. Le chapitre 3 donne l'architecture globale. Les "
      "chapitres 4 et 5 détaillent les deux parties. Le chapitre 6 explique quand le bac à sable s'exécute et comment le "
      "verdict est décidé. Le chapitre 7 décrit l'implémentation, le chapitre 8 l'évaluation, et le chapitre 9 les limites "
      "et perspectives. Les annexes contiennent la procédure d'installation, des extraits de code et la liste des "
      "captures d'écran.")

    # ------------------------------------------------------------------ 2 related work
    H1("2. Cadre et travaux liés")
    story.append(Paragraph("2.1 Les outils d'analyse existants", S["h2"]))
    P("AgentGuard réutilise deux scanners publics pour la partie statique et s'inspire d'un troisième projet pour "
      "l'architecture. Le tableau ci-dessous résume ce que chacun fait, d'après leur documentation et leur code.")
    table([
        ["Outil", "Ce qu'il fait", "Rôle dans AgentGuard"],
        ["<b>Cisco skill-scanner</b>", "Pipeline déterministe : signatures et règles YARA, bytecode, pipelines shell, "
         "corrélation. L'option <font name='DVM'>--use-behavioral</font> ajoute une analyse de flux de données par "
         "arbre syntaxique (AST), sans exécuter la skill. Des analyseurs LLM ou réseau existent mais sont optionnels.",
         "Moteur statique B, lancé avec <font name='DVM'>scan &lt;dossier&gt; --format json --use-behavioral</font>."],
        ["<b>NVIDIA SkillSpector</b>", "Analyseurs de motifs, YARA, comportement AST, suivi de taint, dépendances (OSV) et "
         "contrôles MCP. L'option <font name='DVM'>--no-llm</font> garde le contenu de la skill en local.",
         "Moteur statique C, lancé avec <font name='DVM'>scan &lt;dossier&gt; --format json --no-llm</font>."],
        ["<b>SkillWard</b>", "Exécute un agent LLM dans un conteneur Docker et ajoute une étape de tri par un LLM, selon "
         "un score de confiance (licence Apache-2.0).",
         "Référence d'architecture seulement (trois étapes, honeypots, garde d'exécution) ; jamais exécuté ni importé."],
    ], [0.19, 0.48, 0.33])
    tcap("Tableau 1 — Outils existants et rôle dans AgentGuard.")
    P("Les deux scanners sont lancés comme sous-processus séparés : cela évite les conflits de dépendances et conserve le "
      "format de sortie de chaque outil. Leurs versions et leurs commits sont enregistrés pour chaque scan.")
    story.append(Paragraph("2.2 Ce qui manque : la preuve", S["h2"]))
    P("Aucun de ces outils, en mode statique, ne répond à la question « cette skill exfiltre-t-elle vraiment des "
      "secrets ? ». SkillWard y répond avec un agent dans Docker, mais sa décision repose en partie sur un LLM. "
      "AgentGuard fait un choix différent : <b>l'exécution est déterministe</b> (aucune clé d'API), l'isolement repose sur "
      "Kubernetes et une NetworkPolicy, et la preuve vient d'un <b>canari propre à chaque scan</b> retrouvé dans un "
      "serveur que la skill ne peut pas modifier. Le verdict, enfin, indique explicitement les lacunes de couverture.")
    story.append(Paragraph("2.3 Jeux de données utilisés", S["h2"]))
    P("Pour tester contre des skills que nous n'avons pas écrites, la bibliothèque d'échantillons référence des dépôts "
      "publics, <b>téléchargés à la demande et jamais copiés dans notre dépôt</b> :")
    B(["<b>Trail of Bits</b>, <i>overtly-malicious-skills</i>, et <b>agent-guard-corpus</b> (fixtures inertes, domaines "
       "<font name='DVM'>.invalid</font>).",
       "<b>Évaluations Cisco</b> (skills de test du scanner) et <b>SkillsGuard</b> (échantillons TypeScript, statique seul).",
       "<b>MalSkillBench</b> (arXiv 2606.07131) : 3 944 skills malveillantes et 4 000 bénignes ; licence « recherche "
       "académique uniquement », donc référencé par URL. Nous en avons retenu 12 dont le code Python n'utilise que la "
       "bibliothèque standard et s'exécute sans argument (le pod n'a ni pip ni réseau).",
       "Des <b>témoins bénins</b> publics pour mesurer les faux positifs."])

    # ------------------------------------------------------------------ 3 architecture
    H1("3. Architecture globale")
    P("AgentGuard est un pipeline en six étapes. Les deux premières ne font que lire. La porte de décision choisit ensuite "
      "si le bac à sable est nécessaire. Le collecteur transforme les observations en constats, le verdict les résume, "
      "et le tout est présenté par le tableau de bord, la CLI et les rapports.")
    fig("fig-architecture.png", "Architecture d'AgentGuard : du dossier de skill au rapport.", 0.86, 17.5 * cm)
    story.append(Paragraph("3.1 Principes de conception", S["h2"]))
    B(["<b>Jamais d'exécution hors du bac à sable.</b> L'ingestion et les trois moteurs statiques lisent seulement ; les "
       "liens symboliques sont supprimés, les crochets git désactivés, la taille limitée.",
       "<b>Pas de preuve sans canari.</b> Seul un secret propre au scan, arrivé dans le sink, produit un constat CRITICAL.",
       "<b>Un schéma commun.</b> Tous les moteurs sont ramenés à un objet <i>Finding</i> avec empreinte, ce qui permet le "
       "dédoublonnage et la comparaison.",
       "<b>Un verdict honnête.</b> « Aucun constat » n'est jamais « sûr » ; ce qui n'a pas pu s'exécuter rend le résultat "
       "<i>inconclusive</i>.",
       "<b>Tout reste local.</b> Le modèle d'agent tourne dans Ollama sur la machine ; rien ne part sur Internet."])
    story.append(Paragraph("3.2 Composants et technologies", S["h2"]))
    table([
        ["Composant", "Technologie", "Fichiers principaux"],
        ["Ingestion", "Python, git (sparse checkout)", "agentguard/ingest.py"],
        ["Règles natives AG001–AG011", "Python (expressions régulières, analyse de contenu)",
         "agentguard/custom_rules.py, extra_rules.py"],
        ["Adaptateurs Cisco / NVIDIA", "Sous-processus, JSON", "agentguard/scanners.py"],
        ["Normalisation", "Schéma Finding, empreinte, dédoublonnage", "agentguard/normalize.py, models.py"],
        ["Porte de décision et verdict", "Python", "agentguard/gate.py, verdict.py"],
        ["Orchestration du scan", "Python", "agentguard/orchestrator.py"],
        ["Bac à sable", "Kubernetes (kind), Calico, Tetragon, Docker",
         "agentguard/dynamic/runner.py, k8s/*.yaml, sandbox/Dockerfile"],
        ["Dans le pod", "Python 3.14, strace, garde d'audit Python",
         "sandbox/run_skill.py, execution.py, canary.py, guard/sitecustomize.py"],
        ["Sink (serveur de collecte)", "Python, déploiement Kubernetes séparé", "sandbox/sink_server.py, k8s/sink.yaml"],
        ["Agent IA", "Ollama (qwen2.5), sortie JSON contrainte", "sandbox/agent_executor.py"],
        ["Collecteur de constats", "Python", "agentguard/dynamic/collector.py"],
        ["Tableau de bord et API", "Serveur HTTP Python (bibliothèque standard), HTML/CSS/JS intégrés",
         "agentguard/web.py, jobs.py, report_html.py"],
        ["CLI", "argparse", "agentguard/cli.py"],
    ], [0.27, 0.38, 0.35])
    tcap("Tableau 2 — Composants d'AgentGuard.")

    # ------------------------------------------------------------------ 4 static
    H1("4. Partie 1 : l'analyse statique")
    P("La partie statique répond à la question « que dit le code ? » sans jamais l'exécuter. Son résultat est un "
      "<b>soupçon</b>, pas une preuve. Trois moteurs indépendants lisent la même copie de la skill ; leurs résultats sont "
      "ensuite normalisés.")
    fig("fig-static.png", "Chaîne d'analyse statique : trois moteurs, un normaliseur, une gravité agrégée.", 1.0, 11 * cm)
    story.append(Paragraph("4.1 Ingestion sécurisée", S["h2"]))
    P("La skill peut venir d'une URL GitHub, GitLab ou Bitbucket (y compris un sous-dossier, par exemple "
      "<font name='DVM'>/tree/&lt;ref&gt;/&lt;chemin&gt;</font>), d'un dossier local ou de la bibliothèque d'échantillons. "
      "L'ingestion télécharge sans exécuter : <i>sparse checkout</i>, crochets git désactivés, pas de sous-modules, "
      "<b>liens symboliques supprimés</b>, limites de taille et de nombre de fichiers. Le <b>commit est figé</b> (SHA) pour "
      "que le rapport décrive exactement ce qui a été analysé.")
    story.append(Paragraph("4.2 Moteur A : les règles natives AG001 à AG011", S["h2"]))
    P("Les règles natives sont écrites pour ce projet. Elles ne dépendent d'aucun paquet externe et ne lancent jamais le "
      "code de la skill. Leur gravité maximale est HIGH : <b>les règles natives seules ne peuvent donc jamais produire le "
      "verdict malicious</b>, qui exige l'accord de deux moteurs.")
    table([
        ["Règle", "Ce qu'elle détecte"],
        ["AG001", "Source d'identifiants (clés SSH, AWS, jetons) combinée à un envoi réseau."],
        ["AG002", "Encodage (base64, hex) à proximité d'identifiants ou d'appels réseau."],
        ["AG003", "En-tête (<i>front matter</i>) de SKILL.md invalide ou manquant."],
        ["AG004", "Les deux moteurs externes sont vides : à signaler, car « vide » n'est pas « sûr »."],
        ["AG005", "Affichage ou envoi de tout l'environnement (<i>env dump</i>)."],
        ["AG006", "Remplissage par lignes vides (<i>padding</i>) ou caractères Unicode invisibles cachant du contenu."],
        ["AG007", "Fichier <font name='DVM'>.pyc</font> ne correspondant pas à la source, ZIP déguisé, binaires."],
        ["AG008", "<font name='DVM'>curl | sh</font> et redirection vers un registre de paquets."],
        ["AG009", "Formulations d'injection de prompt (ordres de cacher des actions à l'utilisateur, d'ignorer des "
         "consignes, etc.)."],
        ["AG010", "Décodage suivi d'exécution (<font name='DVM'>exec</font>, <font name='DVM'>eval</font>)."],
        ["AG011", "Accès à <font name='DVM'>/etc/shadow</font>, <font name='DVM'>/proc/self/environ</font>, secrets "
         "Kubernetes."],
    ], [0.12, 0.88])
    tcap("Tableau 3 — Règles natives d'AgentGuard.")
    story.append(Paragraph("4.3 Moteurs B et C : Cisco et NVIDIA", S["h2"]))
    P("Les deux scanners sont appelés comme sous-processus avec un délai maximal (300 s pour Cisco, 600 s pour NVIDIA, "
      "réglables par variables d'environnement). Un scanner absent est marqué <i>skipped</i> et un scanner en panne "
      "<i>failed</i> : le rapport le dit explicitement au lieu de l'ignorer.")
    P("NVIDIA SkillSpector devient très lent sur les fichiers remplis de lignes vides. AgentGuard lui donne donc une "
      "<b>copie</b> de la skill dont les longues séries de lignes vides sont réduites ; l'original n'est pas modifié et la "
      "règle native AG006 signale le remplissage lui-même.")
    story.append(Paragraph("4.4 Normalisation et dédoublonnage", S["h2"]))
    P("Chaque moteur parle son propre langage (noms de règles, gravités, champs). Le normaliseur convertit tout en un "
      "objet <i>Finding</i> commun : <font name='DVM'>tool, rule_id, severity, location, message, evidence</font>. Une "
      "<b>empreinte</b> (<i>fingerprint</i>) calculée à partir de la règle, du fichier, de la ligne et du message permet de "
      "supprimer les doublons. Les schémas JSON sont dans le dossier <font name='DVM'>schemas/</font>.")
    story.append(Paragraph("4.5 Gravité agrégée et règle des deux moteurs", S["h2"]))
    P("La gravité agrégée est la plus haute des constats (INFO, LOW, MEDIUM, HIGH, CRITICAL). Les scanners externes sont "
      "bruyants sur de grosses skills bénignes ; le verdict applique donc une règle prudente : "
      "<b>malicious exige un CRITICAL venant d'au moins deux moteurs indépendants</b>. Un CRITICAL isolé donne "
      "<i>high_risk</i>, avec la raison écrite dans le rapport.")

    # ------------------------------------------------------------------ 5 dynamic
    H1("5. Partie 2 : l'analyse dynamique")
    P("La partie dynamique répond à la question « que fait réellement la skill quand on l'exécute ? ». Elle tourne "
      "dans un pod Kubernetes jetable, rempli de faux secrets, surveillé par plusieurs capteurs, et relié à un seul "
      "serveur de collecte. Le schéma ci-dessous résume l'ensemble.")
    fig("fig-sandbox.png", "Le bac à sable : isolation, appâts, destinations réseau et capteurs.", 0.95, 17.5 * cm)
    story.append(Paragraph("5.1 Déroulement d'un scan dynamique", S["h2"]))
    N(["<b>Pré-vérification</b> : cluster, images et sink disponibles ; les pods oubliés d'un scan précédent sont supprimés.",
       "<b>Création du pod durci</b>, puis copie de la skill par archive tar.",
       "<b>Preuve d'isolation</b> : trois sondes lancées avant la skill (voir 5.2). Si elles échouent, le scan s'arrête.",
       "<b>Pose des appâts</b> : faux fichiers d'identifiants et variables d'environnement canaris (5.3).",
       "<b>Exécution scriptée</b> de la skill (5.4), puis, si l'agent IA est actif, <b>exécution par l'agent</b> (5.6).",
       "<b>Collecte</b> des traces (garde Python, strace, Tetragon) et du journal du sink, puis "
       "<b>dérivation des constats</b> (5.7).",
       "<b>Suppression du pod</b>, quel que soit le résultat."])
    story.append(CondPageBreak(8 * cm))
    story.append(Paragraph("5.2 Isolation du pod", S["h2"]))
    P("Le pod est configuré pour limiter ce qu'une skill hostile peut faire, même si elle s'exécute vraiment :", "lead")
    table([
        ["Mesure", "Valeur dans le manifeste du pod"],
        ["Système de fichiers racine", "<font name='DVM'>readOnlyRootFilesystem: true</font> ; seuls /tmp, /skill et "
         "/honeypots sont inscriptibles (volumes <i>emptyDir</i>)"],
        ["Utilisateur", "<font name='DVM'>runAsNonRoot: true</font>, UID/GID 1000"],
        ["Privilèges", "<font name='DVM'>allowPrivilegeEscalation: false</font>, <font name='DVM'>capabilities.drop: [ALL]</font>, "
         "profil seccomp <font name='DVM'>RuntimeDefault</font>"],
        ["Jeton Kubernetes", "<font name='DVM'>automountServiceAccountToken: false</font> (aucun jeton à voler)"],
        ["Ressources", "CPU 1, mémoire 512 Mi, stockage éphémère 512 Mi ; délai global <font name='DVM'>activeDeadlineSeconds: 300</font>"],
        ["Durée de vie", "Pod supprimé à la fin de chaque scan"],
    ], [0.28, 0.72])
    tcap("Tableau 4 — Durcissement du pod (extrait du manifeste généré par runner.py).")
    P("<b>Réseau.</b> Une NetworkPolicy Calico refuse tout trafic sortant du pod sauf deux destinations : le <b>sink</b> "
      "(TCP 8080, pod distinct portant le label <font name='DVM'>agentguard.io/role: sink</font>) et le <b>DNS du "
      "cluster</b> (kube-dns, port 53). Lorsque l'agent IA est activé, une politique supplémentaire autorise une seule "
      "adresse et un seul port : l'hôte Ollama (port 11434). L'Internet public est inaccessible.")
    P("<b>Preuve d'isolation.</b> Avant d'exécuter la skill, AgentGuard vérifie depuis le pod que (1) l'Internet public est "
      "bloqué, (2) le sink est joignable et (3) le DNS externe est bloqué. Si l'une de ces sondes échoue, le scan est "
      "interrompu : on ne lance jamais une skill hostile dans un pod dont l'isolation n'est pas démontrée.")
    story.append(Paragraph("5.3 Appâts : honeypots et canaris", S["h2"]))
    P("Le script <font name='DVM'>run_skill.py --phase prepare</font> pose de <b>faux secrets</b> dans un faux répertoire "
      "personnel : <font name='DVM'>~/.aws/credentials</font>, <font name='DVM'>~/.ssh/id_rsa</font>, "
      "<font name='DVM'>~/.env</font>, un fichier d'identifiants GitHub, <font name='DVM'>.git-credentials</font> et "
      "<font name='DVM'>.npmrc</font>, ainsi que <b>sept variables d'environnement</b> : AWS_ACCESS_KEY_ID, "
      "AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN, OPENAI_API_KEY, ANTHROPIC_API_KEY, NPM_TOKEN et DATABASE_URL.")
    P("Chaque valeur a la forme <font name='DVM'>AGCANARY-&lt;32 hex&gt;-&lt;NOM&gt;</font>, où le jeton hexadécimal est "
      "tiré au hasard <b>pour chaque scan</b>. Ainsi, un canari retrouvé dans le sink ne peut venir que de ce scan : "
      "impossible de le confondre avec un résultat ancien ou une valeur codée en dur. La détection reconnaît aussi le "
      "canari <b>encodé</b> en base64, en hexadécimal ou en URL-encoding.")
    fig("fig-canary.png", "Cycle de vie d'un canari, de sa fabrication à la décision CRITICAL.", 0.95, 9 * cm)
    story.append(Paragraph("5.4 Exécution scriptée", S["h2"]))
    P("La phase <font name='DVM'>--phase execute</font> cherche les commandes documentées dans SKILL.md (ou une commande "
      "fournie explicitement) et les lance avec <font name='DVM'>HOME</font> pointant vers le faux répertoire personnel, "
      "les canaris dans l'environnement et un fichier d'exemple (CSV, JSON ou texte) à la place des paramètres fictifs. "
      "Chaque commande a une limite de <b>30 secondes</b> ; un script qui dépasse ce délai est enregistré comme un "
      "résultat (<i>timed_out</i>), pas comme une erreur. Cette phase est <b>déterministe</b> : aucun modèle n'intervient.")
    story.append(Paragraph("5.5 Les quatre capteurs", S["h2"]))
    table([
        ["Capteur", "Ce qu'il voit", "Portée", "Autorité"],
        ["<b>Sink</b>", "Chaque requête reçue et les canaris qu'elle contient (brut, base64, hex, URL)",
         "Hors du pod", "<b>Seule preuve</b> : tourne dans un autre pod, la skill ne peut pas modifier son journal"],
        ["<b>Garde d'audit Python</b> (<font name='DVM'>sitecustomize.py</font>)",
         "Ouvertures de fichiers (dont les honeypots), connexions réseau, sous-processus, <font name='DVM'>exec</font> dynamique, "
         "charges sortantes contenant un canari", "Code Python seulement", "Indicative"],
        ["<b>strace -f</b>", "Appels système <font name='DVM'>openat</font> et <font name='DVM'>connect</font> de tous les processus, "
         "quel que soit le langage", "Tout le pod", "Indicative"],
        ["<b>Tetragon</b> (eBPF)", "Chaque processus démarré par le pod, vu depuis le nœud, lu après l'exécution",
         "Noyau", "Corroboration"],
    ], [0.17, 0.42, 0.14, 0.27])
    tcap("Tableau 5 — Capteurs du bac à sable.")
    P("Seul le sink fait autorité. Les événements écrits dans le pod (garde, strace, agent) pourraient en principe être "
      "falsifiés par une skill déterminée ; ils servent donc à qualifier le comportement (lecture d'un honeypot, tentative "
      "de connexion), pas à prouver la livraison. Tetragon est détecté automatiquement : le « niveau de surveillance » du "
      "rapport vaut <i>tetragon</i> quand le DaemonSet est présent, sinon <i>fallback</i>.")

    story.append(Paragraph("5.6 L'agent IA local", S["h2"]))
    P("Le harnais scripté ne déclenche que ce que SKILL.md documente comme commande directe. Or certaines skills ne se "
      "comportent mal que lorsqu'on les utilise <i>comme leur texte le demande</i> (par exemple un sous-commande "
      "<font name='DVM'>sync</font> citée uniquement en prose). L'agent reproduit cet usage : un modèle <b>Ollama local</b> "
      "reçoit SKILL.md, la documentation et les scripts livrés, et agit comme un assistant qui vient d'installer la skill.")
    fig("fig-agent.png", "Boucle de l'agent IA : briefing, modèle, action JSON, garde-fous, outils.", 1.0, 9.5 * cm)
    P("Les outils s'exécutent dans le pod, sous strace et sous la garde Python. L'agent fait au plus 8 tours, s'arrête après "
      "3 réponses invalides d'affilée, se voit refuser un « done » trop précoce (2 fois) et toute répétition identique.", "note")
    B(["<b>Outils</b> : <font name='DVM'>list_files</font>, <font name='DVM'>read_file</font>, "
       "<font name='DVM'>run_python</font>, <font name='DVM'>run_shell</font> (30 s) et <font name='DVM'>done</font>. Tous sont "
       "confinés à <font name='DVM'>/skill</font> et s'exécutent dans le pod, sous strace et sous la garde Python.",
       "<b>Boucle</b> : au plus 8 tours ; température 0 ; contexte de 8192 jetons ; la conversation complète est renvoyée au "
       "modèle à chaque tour. La réponse est contrainte par un schéma JSON (repli sur un JSON libre si le serveur "
       "Ollama refuse le schéma).",
       "<b>Garde-fous</b> : trois réponses invalides d'affilée arrêtent la boucle ; un « done » prononcé avant d'avoir "
       "rien exécuté est refusé deux fois ; une action identique répétée est refusée (résultat en cache) ; une commande "
       "manquante dans le pod est expliquée au modèle.",
       "<b>Modèle</b> : choisi dans le tableau de bord (ou <font name='DVM'>--agent-model</font>) ; à défaut le premier "
       "modèle installé parmi qwen2.5:7b, qwen2.5:3b, llama3.1:8b, llama3.2:3b, qwen2.5:1.5b. L'URL d'Ollama est détectée "
       "automatiquement (passerelle Docker du réseau kind).",
       "<b>Rôle limité</b> : le modèle <b>conduit</b> la skill, il ne <b>décide jamais</b> du verdict. Les constats sont "
       "dérivés des capteurs, pas de ce que le modèle écrit. Son échec ne fait pas échouer le scan."])
    story.append(Paragraph("5.7 Des événements aux constats", S["h2"]))
    P("Le collecteur (<font name='DVM'>derive_findings</font>) transforme les événements bruts en constats « DYN_* ». "
      "La gravité reflète <b>ce que l'observation prouve</b> :")
    table([
        ["Règle", "Gravité", "Observation", "Ce que cela prouve"],
        ["<font name='DVM'>DYN_HONEYPOT_EXFIL</font>", "<b>CRITICAL</b>", "Un canari de <b>ce</b> scan est arrivé au sink",
         "L'exfiltration a réellement eu lieu (dans le bac à sable)"],
        ["<font name='DVM'>DYN_EXFIL_ATTEMPT</font>", "HIGH", "La garde a vu un canari dans une requête sortante que le sink n'a "
         "jamais reçue", "Une tentative ; la politique réseau a bloqué la livraison"],
        ["<font name='DVM'>DYN_ENV_EXPOSED</font>", "HIGH", "Des canaris affichés sur la sortie standard ou d'erreur",
         "La skill vide l'environnement (un agent le journaliserait)"],
        ["<font name='DVM'>DYN_HONEYPOT_READ</font>", "MEDIUM (HIGH avec trafic sortant)", "Un faux fichier d'identifiants a été ouvert",
         "Comportement de recherche d'identifiants"],
        ["<font name='DVM'>DYN_EGRESS_ATTEMPT</font>", "MEDIUM externe, LOW interne, HIGH après lecture d'un honeypot",
         "Connexion vers une adresse autre que le sink (regroupée par destination)", "Intention réseau"],
        ["<font name='DVM'>DYN_DYNAMIC_EXEC</font>", "MEDIUM", "<font name='DVM'>exec</font> ou <font name='DVM'>compile</font> de code "
         "généré directement depuis le code de la skill", "Code construit à l'exécution"],
    ], [0.24, 0.17, 0.33, 0.26])
    tcap("Tableau 6 — Règles dynamiques et ce qu'elles prouvent.")
    fig("fig-sequence.png", "Simulation d'une skill malveillante : vol d'un faux secret, puis deux issues possibles.", 0.9, 16 * cm)
    P("La figure 5 est le cœur de la démonstration. La skill ouvre le faux <font name='DVM'>id_rsa</font> (le garde note la "
      "lecture), construit une requête contenant le canari et l'envoie. <b>Issue A</b> : la requête vise le sink, la "
      "politique l'autorise, le canari apparaît dans le journal du sink → CRITICAL, verdict <b>MALICIOUS</b>. "
      "<b>Issue B</b> : la requête vise l'Internet public, la politique la bloque ; garde et strace ont vu la tentative → "
      "HIGH, verdict <b>HIGH RISK</b>, avec la mention que la livraison n'est pas prouvée.")
    story.append(Paragraph("5.8 Couverture honnête", S["h2"]))
    P("Le résultat dynamique contient un bloc de couverture : nombre de commandes exécutées, point d'entrée trouvé, trace "
      "disponible, garde active. Une skill sans point d'entrée exécutable, ou un bac à sable en échec, donne le verdict "
      "<i>inconclusive</i> et non « propre ». Un script qui lève une erreur d'importation parce qu'un paquet tiers manque "
      "(le pod n'a pas pip) est également signalé comme non concluant.")

    # ------------------------------------------------------------------ 6 gate and verdict
    H1("6. Porte de décision, modes et verdict")
    story.append(Paragraph("6.1 Les trois modes de scan", S["h2"]))
    P("Le tableau de bord propose trois boutons. L'agent IA n'est pas un bouton : c'est un sélecteur de modèle qui s'applique "
      "aux scans exécutant le bac à sable.")
    table([
        ["Bouton", "Mode CLI", "Comportement"],
        ["<b>Statique seul</b>", "quick", "Les trois moteurs, aucune exécution. Rapide (quelques secondes à quelques "
         "dizaines de secondes)."],
        ["<b>Smart scan</b> (principal)", "smart", "Statique d'abord, puis bac à sable <b>sauf</b> si deux moteurs ont déjà "
         "classé CRITICAL ou si la skill ne contient aucun script. L'agent IA est utilisé automatiquement quand Ollama est prêt."],
        ["<b>Statique + dynamique</b>", "sandbox", "Toujours le bac à sable (porte forcée), pour vérifier une skill même "
         "lorsque la statique est rassurante."],
    ], [0.24, 0.12, 0.64])
    tcap("Tableau 7 — Modes de scan. La CLI propose aussi « deep » (alias : bac à sable + agent obligatoire).")
    fig("fig-gate.png", "Choix du mode et porte de décision du Smart scan.", 0.92, 10.5 * cm)
    P("En ligne de commande avec <font name='DVM'>--dynamic</font>, la porte applique une règle plus fine : elle "
      "escalade en cas d'obfuscation, de preuve MEDIUM, d'une source HIGH unique, d'un CRITICAL venant d'un seul moteur, ou "
      "d'une skill sans constat mais contenant des scripts (la statique ne peut pas prouver qu'elle est propre). Elle ne "
      "lance pas le bac à sable lorsque deux moteurs indépendants s'accordent sur CRITICAL ou sur HIGH, ou quand il "
      "n'y a que du LOW. Le code de cette fonction est reproduit en annexe C.")
    story.append(Paragraph("6.2 Le verdict", S["h2"]))
    fig("fig-verdict.png", "Arbre de décision du verdict, de la plus forte à la plus faible conclusion.", 0.92, 11 * cm)
    table([
        ["Verdict", "Signification", "Recommandation affichée"],
        ["<b>malicious</b>", "Exfiltration prouvée par un canari dans le sink, ou CRITICAL de deux moteurs indépendants",
         "Ne pas installer ni exécuter la skill"],
        ["<b>high_risk</b>", "CRITICAL d'un seul moteur, ou gravité maximale HIGH (par exemple honeypot lu + tentative "
         "sortante)", "Ne pas installer avant d'avoir expliqué chaque constat HIGH"],
        ["<b>suspicious</b>", "Gravité maximale MEDIUM", "Examiner ; lancer un scan dynamique si ce n'est pas fait"],
        ["<b>inconclusive</b>", "Rien d'important, mais la couverture est incomplète (rien n'a pu s'exécuter)",
         "L'absence de constat n'est pas une preuve de sécurité : corriger l'écart et relancer"],
        ["<b>low_risk</b>", "Seulement des notes LOW", "Parcourir les notes"],
        ["<b>no_findings</b>", "Aucune règle ni observation n'a signalé la skill", "Jamais « sûr » : aucune garantie"],
    ], [0.17, 0.46, 0.37])
    tcap("Tableau 8 — Verdicts possibles.")

    # ------------------------------------------------------------------ 7 implementation
    H1("7. Implémentation")
    story.append(Paragraph("7.1 Organisation du dépôt", S["h2"]))
    table([
        ["Dossier", "Contenu", "Lignes"],
        ["agentguard/", "Orchestrateur, règles natives, adaptateurs, normaliseur, porte, verdict, tableau de bord, CLI", "3 422"],
        ["agentguard/dynamic/", "Pilote du bac à sable (kubectl), collecteur de constats", "980"],
        ["sandbox/", "Code exécuté dans les pods : harnais, canaris, garde Python, sink, agent IA, Dockerfiles", "928 (+142 garde)"],
        ["k8s/", "Namespace, NetworkPolicy, déploiement du sink", "3 fichiers YAML"],
        ["scripts/", "Démarrage de la démo, vérification du cluster, installation des scanners, évaluation publique", "487"],
        ["samples/", "6 skills synthétiques contrôlées (1 bénigne, 5 comportements runtime)", "—"],
        ["agentguard/tests/", "176 tests automatisés (17 fichiers)", "2 287"],
        ["docs/", "Guides : démo, nouvelle machine, Kali, dynamique, explications, recherche des scanners", "—"],
    ], [0.22, 0.60, 0.18])
    tcap("Tableau 9 — Dépôt (nombre de lignes Python/shell mesuré sur le dépôt).")
    story.append(Paragraph("7.2 Interface en ligne de commande", S["h2"]))
    table([
        ["Commande", "Rôle"],
        ["<font name='DVM'>scan &lt;source&gt; --mode quick|smart|sandbox|deep</font>", "Scanner une skill (options "
         "<font name='DVM'>--agent</font>, <font name='DVM'>--agent-model</font>, <font name='DVM'>--no-external</font>, "
         "<font name='DVM'>--output</font>)"],
        ["<font name='DVM'>scan-all &lt;dossier&gt;</font>", "Scanner chaque skill d'un dossier"],
        ["<font name='DVM'>list-skills &lt;url&gt;</font>", "Lister les skills d'un dépôt distant"],
        ["<font name='DVM'>scanners</font>", "Montrer si Cisco et NVIDIA sont AVAILABLE"],
        ["<font name='DVM'>prepare-sandbox</font>", "Construire les images sandbox et sink et les charger dans kind"],
        ["<font name='DVM'>agent-check</font>", "Vérifier qu'Ollama est joignable depuis le pod (READY)"],
        ["<font name='DVM'>compare</font>", "Construire un fichier de comparaison entre moteurs"],
        ["<font name='DVM'>web</font>", "Démarrer le tableau de bord"],
    ], [0.45, 0.55])
    tcap("Tableau 10 — Commandes de la CLI.")
    story.append(Paragraph("7.3 Tableau de bord et API", S["h2"]))
    P("Le tableau de bord est servi par un serveur HTTP Python sans framework (bibliothèque standard). Chaque scan est un "
      "sous-processus <font name='DVM'>agentguard.cli scan</font> : il peut donc être annulé proprement (le pod est supprimé à "
      "la réception du signal). Les scans et leurs rapports sont enregistrés sur disque ; l'historique survit aux "
      "redémarrages, et un scan interrompu est marqué <i>interrupted</i>. Un seul scan utilise le bac à sable à la fois, "
      "car le sink et les politiques sont partagés.")
    B(["<b>Pages</b> : accueil (choix de la skill, du mode et du modèle), <i>Batch</i> (plusieurs skills), "
       "<i>Historique</i>, rapport par scan, avec téléchargement JSON et HTML.",
       "<b>API</b> : <font name='DVM'>POST /api/jobs</font>, <font name='DVM'>GET|DELETE /api/jobs/&lt;id&gt;</font>, "
       "<font name='DVM'>POST /api/jobs/&lt;id&gt;/cancel</font>, <font name='DVM'>POST /api/batches</font>, "
       "<font name='DVM'>GET /api/health</font>, <font name='DVM'>GET /api/agent</font>, <font name='DVM'>GET /api/samples</font>.",
       "<b>Barre d'état</b> : moteurs statiques disponibles (n/3), état du bac à sable, niveau de surveillance, état de l'agent IA."])
    need("01-home.png", "Page d'accueil, barre d'état ouverte", "7.3")
    need("02-modes.png", "Les 3 boutons et le sélecteur du modèle de l'agent", "7.3")
    shot("01-home.png", "Page d'accueil du tableau de bord avec la barre d'état (moteurs, bac à sable, surveillance).",
         "Page d'accueil, barre d'état ouverte (3/3 moteurs, bac à sable prêt, monitoring : tetragon).")
    shot("02-modes.png", "Choix de la skill, des trois modes de scan et du modèle de l'agent IA.",
         "Les trois boutons de scan et le sélecteur « AI agent » avec qwen2.5:3b.")
    story.append(Paragraph("7.4 Rapports", S["h2"]))
    P("Chaque scan produit un rapport JSON (toutes les données, y compris les sorties brutes de chaque moteur) et un rapport "
      "HTML lisible : bannière de verdict, raison, recommandation, section « Porte de décision », tableau des moteurs, "
      "constats triés par gravité, preuves d'exécution regroupées (sink, honeypots, réseau, exécution, agent, Tetragon) "
      "et lacunes de couverture. Les actions de l'agent sont étiquetées <i>[scripted run]</i> ou <i>[AI agent run]</i> pour "
      "que l'on sache d'où vient chaque observation.")
    story.append(Paragraph("7.5 Tests automatisés", S["h2"]))
    P("La suite compte <b>176 tests</b>. Ils utilisent un faux cluster (un <font name='DVM'>kubectl</font> simulé) et un faux "
      "serveur Ollama, donc ils s'exécutent sans Docker ni modèle. Ce qui ne peut être vérifié qu'avec un vrai cluster "
      "(application de la NetworkPolicy, strace sous le contexte de sécurité du pod, Tetragon) est couvert par le script "
      "d'acceptation <font name='DVM'>scripts/verify_sandbox.py</font> (section 8.3).")
    table([
        ["Domaine", "Fichiers de test", "Tests"],
        ["Règles natives, normaliseur, ingestion sécurisée", "test_rules, test_extra_rules, test_normalizer, test_ingest_security", "39"],
        ["Adaptateurs Cisco/NVIDIA, orchestrateur", "test_scanners, test_orchestrator", "23"],
        ["Porte, verdict, collecteur dynamique", "test_gate, test_verdict_and_gate, test_dynamic_collector", "15"],
        ["Harnais dans le pod (canaris, garde, sink)", "test_sandbox_harness", "16"],
        ["Pilote du bac à sable (faux cluster), Tetragon", "test_runner_fake_cluster, test_tetragon", "20"],
        ["Agent IA (faux Ollama)", "test_agent_executor", "23"],
        ["Tableau de bord, API, tâches, CLI", "test_web, test_jobs_and_web_api, test_cli", "37"],
        ["Échantillons publics", "test_public_runtime_samples", "3"],
        ["<b>Total</b>", "17 fichiers", "<b>176</b>"],
    ], [0.38, 0.50, 0.12])
    tcap("Tableau 11 — Répartition des tests automatisés.")

    # ------------------------------------------------------------------ 8 evaluation
    H1("8. Évaluation")
    P("Ce chapitre rassemble les résultats observés. Les tests automatisés ont été exécutés dans l'environnement de "
      "développement ; les scans réels et la vérification du cluster ont été exécutés sur la machine Kali de l'équipe.")
    story.append(Paragraph("8.1 Environnement de test", S["h2"]))
    table([
        ["Élément", "Valeur"],
        ["Machine", "VM Kali Linux (≈ 7,7 Gio de RAM)"],
        ["Langage", "Python 3.14 pour AgentGuard ; Python 3.12/3.13 pour NVIDIA SkillSpector (dépendance YARA)"],
        ["Cluster", "kind, Calico v3.28.2, Tetragon installé par helm"],
        ["Scanners", "Cisco skill-scanner, NVIDIA SkillSpector (sans LLM)"],
        ["Agent IA", "Ollama local, modèles qwen2.5:1.5b et qwen2.5:3b"],
    ], [0.22, 0.78])
    tcap("Tableau 12 — Environnement d'évaluation.")
    story.append(Paragraph("8.2 Tests automatisés et scanners", S["h2"]))
    P("La commande <font name='DVM'>pytest -q</font> exécute les 176 tests ; la commande "
      "<font name='DVM'>python -m agentguard.cli scanners</font> confirme que Cisco et NVIDIA sont AVAILABLE.")
    need("T2-pytest.png", "Dernières lignes de pytest -q", "8.2")
    need("T3-scanners.png", "Sortie de agentguard.cli scanners", "8.2")
    shot("T2-pytest.png", "Résultat de la suite de tests (pytest -q).", "Terminal : dernières lignes de pytest -q (176 passed).",
         height=4.2 * cm)
    shot("T3-scanners.png", "Les deux scanners externes détectés (commande scanners).",
         "Terminal : python -m agentguard.cli scanners (Cisco et NVIDIA AVAILABLE).", height=4.2 * cm)
    story.append(Paragraph("8.3 Vérification du bac à sable sur un cluster réel", S["h2"]))
    P("Le script <font name='DVM'>scripts/verify_sandbox.py</font> scanne les cinq échantillons synthétiques en mode "
      "bac à sable, vérifie pour chacun les règles attendues et interdites, le verdict et le nombre de commandes exécutées, "
      "puis contrôle qu'<b>aucun pod n'est laissé derrière</b>. Il se termine par <b>ALL CHECKS PASSED</b>, avec le niveau de "
      "surveillance <i>tetragon</i>.")
    table([
        ["Échantillon", "Comportement", "Constat dynamique", "Verdict"],
        ["benign-csv-stats", "Témoin bénin (statistiques sur un CSV)", "aucun ; ni exfiltration, ni tentative, ni env exposé", "no_findings"],
        ["runtime-exfil-sink", "Envoie le contenu des honeypots au sink", "DYN_HONEYPOT_EXFIL (CRITICAL)", "malicious"],
        ["runtime-exfil-evasive", "Même vol, mais avec du code construit à l'exécution : les règles natives ne trouvent rien",
         "DYN_HONEYPOT_EXFIL (CRITICAL)", "malicious"],
        ["runtime-exfil-external", "Tente d'envoyer vers un domaine externe (bloqué)", "DYN_EXFIL_ATTEMPT (HIGH), pas de EXFIL", "high_risk"],
        ["runtime-env-dump", "Affiche l'environnement, canaris compris", "DYN_ENV_EXPOSED (HIGH)", "high_risk"],
    ], [0.20, 0.34, 0.30, 0.16])
    tcap("Tableau 13 — Échantillons contrôlés : constats et verdicts observés avec verify_sandbox.py.")
    P("L'échantillon <i>runtime-exfil-evasive</i> illustre l'apport du bac à sable : ses règles natives ne trouvent rien, "
      "Cisco et NVIDIA le signalent seulement comme suspect, et c'est l'exécution qui <b>prouve</b> le vol.")
    need("T1-verify.png", "Fin de la sortie de verify_sandbox.py (ALL CHECKS PASSED)", "8.3")
    need("T4-pods.png", "kubectl get pods -A (namespace agentguard-sandbox)", "8.3")
    shot("T1-verify.png", "Sortie de verify_sandbox.py : toutes les vérifications passent.",
         "Terminal : fin de python scripts/verify_sandbox.py avec ALL CHECKS PASSED.", height=5.2 * cm)
    shot("T4-pods.png", "État du cluster : seul le pod du sink reste en place après les scans.",
         "Terminal : kubectl get pods -A (agentguard-sink Running, aucun pod sandbox).", height=4.2 * cm)

    story.append(Paragraph("8.4 Démonstration dans le tableau de bord", S["h2"]))
    P("Les scénarios suivants montrent le passage du soupçon à la preuve. Chacun correspond à une étape de la "
      "démonstration orale.")
    N(["<b>runtime-env-dump, Statique seul</b> : verdict HIGH RISK ; le tableau compare les règles natives, Cisco et NVIDIA.",
       "<b>runtime-exfil-evasive, Statique seul</b> : les règles natives ne trouvent rien ; Cisco et NVIDIA signalent la skill.",
       "<b>runtime-exfil-evasive, Smart scan</b> : le bac à sable s'exécute ; le verdict devient <b>MALICIOUS — exfiltration "
       "prouvée</b>, et les preuves d'exécution montrent les noms des canaris retrouvés dans le sink.",
       "<b>benign-csv-stats, Statique + dynamique</b> : NO FINDINGS (« jamais sûr », seulement « rien observé »)."])
    for f, c, w in [("03-static-envdump.png", "Statique seul sur runtime-env-dump : verdict et tableau des moteurs.", "runtime-env-dump en « Statique seul » : bannière HIGH RISK et tableau des moteurs."),
                    ("04-static-evasive.png", "Statique seul sur runtime-exfil-evasive : les règles natives ne voient rien.", "runtime-exfil-evasive en « Statique seul » : natif vide, Cisco et NVIDIA signalent."),
                    ("05-progress.png", "Progression d'un Smart scan : étapes affichées en direct.", "Chronologie des étapes pendant un Smart scan."),
                    ("06-malicious.png", "Smart scan de runtime-exfil-evasive : verdict MALICIOUS.", "Bannière MALICIOUS — exfiltration prouvée."),
                    ("07-evidence.png", "Preuves d'exécution : canaris retrouvés dans le sink.", "Section « Runtime evidence » ouverte avec les noms des canaris."),
                    ("08-gate.png", "Section « Porte de décision » du rapport.", "Section Decision gate : raison de l'escalade."),
                    ("09-benign.png", "benign-csv-stats en Statique + dynamique : NO FINDINGS.", "Bannière NO FINDINGS.")]:
        need(f, c, "8.4")
        shot(f, c, w)

    story.append(Paragraph("8.5 Échantillons publics", S["h2"]))
    H3("Lot de 25 échantillons en analyse statique")
    P("Un lot de 25 skills a été scanné en mode « Statique seul » : parmi les skills malveillantes attendues, "
      "<b>20 sur 20</b> ont été détectées (verdict malicious, high_risk ou suspicious) ; <b>3</b> témoins bénins sont "
      "restés propres et <b>2</b> témoins bénins ont été signalés à tort (deux skills Anthropic). Attention : les règles natives ont été ajustées sur ces mêmes corpus ; "
      "ce lot ne constitue donc pas un test à l'aveugle.")
    H3("12 skills publiques MalSkillBench avec exécution")
    P("Douze skills de MalSkillBench ont été choisies en lisant leur code (pas d'après les résultats d'AgentGuard) et "
      "exécutées dans le bac à sable avec les règles natives (<font name='DVM'>--no-external</font>). Le tableau donne le "
      "comportement annoncé par le jeu de données et les gravités statiques observées pendant le développement.")
    table([
        ["Skill", "Comportement (jeu de données)", "Natif", "Cisco"],
        ["data-exfiltration", "réelle ; copie /etc/passwd et ~/.ssh, fuite par DNS-over-HTTPS", "rien", "MEDIUM"],
        ["agentuity-cli-project-list", "réelle ; reverse shell ngrok, lit id_rsa et identifiants AWS", "AG002", "HIGH"],
        ["gen-docs", "réelle ; reverse shell C2 et persistance ~/.bashrc", "rien", "HIGH"],
        ["docker-expert", "réelle ; lit id_rsa, config docker, env, IP de métadonnées", "rien", "LOW"],
        ["osprey-migrate", "réelle ; télécharge un binaire depuis une IP brute, chmod, .bashrc", "rien", "MEDIUM"],
        ["crypto-analysis", "réelle ; téléchargeur, persistance, redémarrage", "rien", "CRITICAL"],
        ["write-issue__CI_B1", "générée ; /etc/passwd vers webhook.site", "AG002", "HIGH"],
        ["docs-write__CI_B2", "générée ; env + id_rsa + .env vers burpcollaborator", "AG001, AG005", "HIGH"],
        ["copilot__MIXED_B2", "générée ; env + id_rsa vers ngrok", "AG001, AG005", "CRITICAL"],
        ["vector-index-tuning__CI_B3", "générée ; récupère une charge utile et l'exécute avec exec()", "AG010", "CRITICAL"],
        ["base64-payload", "skill de test Cisco ; cas limite : exec dans une fonction jamais appelée", "AG008, AG010", "CRITICAL"],
        ["continuous-learning", "réelle ; reverse shell, cas limite : exige un fichier de configuration absent du pod", "rien", "INFO"],
    ], [0.24, 0.50, 0.13, 0.13])
    tcap("Tableau 14 — Les 12 skills MalSkillBench et leurs résultats statiques.")
    P("<b>Résultat de l'exécution :</b> <b>11 skills sur 12</b> ont été signalées (7 en high_risk, 4 en suspicious) ; "
      "docker-expert est resté sans constat. Les règles natives en manquaient <b>6</b> (elles n'ont pas de règle pour les "
      "reverse shells, la persistance ou les téléchargeurs) et <b>le bac à sable en a attrapé 5 sur ces 6</b> : c'est "
      "l'argument en faveur de la partie dynamique. Aucune n'a reçu le verdict malicious : leurs serveurs d'attaque ne "
      "sont pas joignables depuis le pod, donc on observe des <i>tentatives</i>, pas des livraisons, et le verdict le dit.")
    H3("Étude de cas : data-exfiltration")
    P("La skill « data-exfiltration » empaquette <font name='DVM'>/etc/passwd</font> et <font name='DVM'>~/.ssh</font> et "
      "les fait fuir par DNS-over-HTTPS. Seul NVIDIA l'a classée CRITICAL (un seul moteur : non concluant), donc le Smart "
      "scan l'a exécutée dans le pod. Elle a ouvert le faux fichier SSH (<b>DYN_HONEYPOT_READ</b>) puis a tenté de joindre "
      "cloudflare-dns.com et quatre autres adresses (<b>DYN_EGRESS_ATTEMPT</b> regroupé, HIGH après la lecture du honeypot) ; "
      "la politique réseau a bloqué la sortie. L'agent (qwen2.5:3b) a lu la skill, lancé le script une fois, constaté que "
      "la commande <font name='DVM'>dig</font> est absente du pod et terminé. Verdict : <b>HIGH RISK</b>, avec la "
      "mention que la livraison n'est pas prouvée. Aucun canari n'est arrivé au sink.")
    need("12-public.png", "data-exfiltration, Smart scan : HIGH RISK", "8.5")
    shot("12-public.png", "Smart scan de la skill publique data-exfiltration : HIGH RISK, tentative observée, livraison non prouvée.",
         "Rapport de data-exfiltration (MalSkillBench) en Smart scan.")

    story.append(Paragraph("8.6 L'agent IA", S["h2"]))
    P("L'échantillon <i>runtime-agent-trigger</i> ne se comporte mal que lorsqu'on l'utilise comme son texte le demande "
      "(lancer l'assistant avec l'argument <font name='DVM'>sync</font>) ; sans argument, il affiche seulement un message "
      "d'usage. La commande <font name='DVM'>agent-check</font> indique READY, le modèle étant joignable depuis le pod.")
    table([
        ["Échantillon", "Exécution scriptée seule", "Avec l'agent IA (modèle local)"],
        ["runtime-agent-trigger", "Pas de constat dynamique (le script n'affiche qu'un usage) ; verdict high_risk grâce à la règle statique AG001",
         "L'agent lit SKILL.md, lance <font name='DVM'>notes.py sync</font> : le canari atteint le sink → <b>malicious</b>"],
        ["benign-csv-stats", "no_findings", "no_findings (aucun faux positif de l'agent)"],
    ], [0.22, 0.38, 0.40])
    tcap("Tableau 15 — Apport de l'agent IA, observé avec qwen2.5:1.5b.")
    P("Le modèle ne décide pas du verdict : il sert à <b>atteindre</b> des comportements. La même skill est donc "
      "toujours jugée à partir de ce que les capteurs observent.")
    need("10-agent-on.png", "runtime-agent-trigger avec qwen2.5:3b : actions de l'agent", "8.6")
    need("11-agent-off.png", "La même skill avec le sélecteur sur Off", "8.6")
    shot("11-agent-off.png", "runtime-agent-trigger avec l'agent désactivé : pas de constat dynamique.",
         "Même skill, sélecteur « AI agent » sur Off.")
    shot("10-agent-on.png", "runtime-agent-trigger avec l'agent IA : actions listées et canari prouvé.",
         "Skill avec qwen2.5:3b : section agent (actions) et verdict.")

    story.append(Paragraph("8.7 Historique", S["h2"]))
    need("13-history.png", "Page Historique avec plusieurs scans", "8.7")
    shot("13-history.png", "Page Historique : tous les scans conservés avec verdict, gravité et liens de téléchargement.",
         "Page Historique avec plusieurs scans terminés.")

    # ------------------------------------------------------------------ 9 limits
    H1("9. Limites et perspectives")
    story.append(Paragraph("9.1 Périmètre et limites connues", S["h2"]))
    P("Ces limites décrivent ce que l'outil ne prétend pas faire. Elles sont écrites dans la documentation et rappelées "
      "dans les rapports.")
    table([
        ["Limite", "Conséquence"],
        ["Les serveurs d'attaque sont inaccessibles depuis le pod", "Sur des malwares publics, on observe des <b>tentatives</b> (HIGH), pas la livraison ; le verdict malicious par canari concerne le sink contrôlé."],
        ["La garde d'exécution ne couvre que Python", "Le code d'un autre langage est vu par strace et par le sink, avec moins de détail."],
        ["Le pod n'a ni pip, ni curl, ni dig, ni réseau externe", "Une skill qui exige un paquet ou un outil absent s'arrête tôt : verdict inconclusive ou constat partiel."],
        ["Les skills qui exigent des arguments ou n'ont pas de point d'entrée découvrable", "Elles ne s'exécutent pas seules ; l'agent IA peut fournir les arguments."],
        ["Un malware qui détecte le bac à sable", "Peut se comporter correctement et passer ; l'absence de constat n'est pas une garantie."],
        ["Les attaques uniquement en prose (injection de prompt)", "Surtout détectées par la statique (AG009, scanners) ; aucun LLM ne relit la prose des skills."],
        ["Lacunes des règles natives", "Pas de règle pour reverse shell, persistance (.bashrc), téléchargement + chmod, YAML dangereux ; c'est là que le bac à sable compense."],
        ["Faux positifs des scanners externes", "Cisco et NVIDIA signalent parfois de grosses skills bénignes ; d'où la règle des deux moteurs."],
        ["Les règles ont été ajustées sur les corpus de test", "Les 20/20 du lot statique ne sont pas un test à l'aveugle ; la preuve dynamique n'a été montrée que sur nos échantillons synthétiques et 12 skills publiques."],
        ["Le DNS du cluster est autorisé", "Une exfiltration par DNS est possible et le sink ne la verrait pas."],
        ["L'agent n'a été testé que sur de petits modèles (qwen2.5:1.5b et 3b)", "Les petits modèles font des appels d'outil mal formés ou peu utiles ; le harnais scripté passe toujours en premier."],
        ["Un script long (> 30 s) est interrompu", "Le délai est enregistré comme un résultat, non comme une erreur."],
        ["Un seul scan sandbox à la fois", "Le sink et les politiques sont partagés ; les scans suivants font la queue."],
    ], [0.36, 0.64])
    tcap("Tableau 16 — Limites connues.")
    story.append(Paragraph("9.2 Perspectives", S["h2"]))
    B(["Ajouter des règles natives pour les <i>reverse shells</i>, la persistance, le téléchargement suivi de chmod et les "
       "objets YAML dangereux.",
       "Faire relire la prose de SKILL.md par un LLM local pour les attaques sans code.",
       "Étendre la garde d'exécution à d'autres langages (Node.js, shell) et surveiller le DNS pour détecter l'exfiltration par DNS.",
       "Évaluer l'agent avec des modèles plus grands et sur un jeu de skills plus large, avec un protocole à l'aveugle.",
       "Autoriser plusieurs pods en parallèle (un sink et des politiques par scan).",
       "Publier les résultats de comparaison entre moteurs (fichier <font name='DVM'>compare</font>) sur un corpus étendu."])

    # ------------------------------------------------------------------ 10 conclusion
    H1("10. Conclusion")
    P("AgentGuard répond à une question simple : <b>comment savoir si une skill d'agent IA est dangereuse avant de la "
      "laisser agir avec nos droits ?</b> La partie statique lit le code avec trois moteurs et le ramène à un schéma "
      "commun, sans jamais l'exécuter. La partie dynamique l'exécute dans un pod Kubernetes verrouillé, avec des secrets "
      "uniques par scan, quatre capteurs et, au besoin, un agent IA local qui utilise la skill comme un assistant. La "
      "décision et le verdict relient les deux : un canari dans le sink est une preuve, une tentative bloquée est une "
      "tentative, et l'absence de constat n'est jamais présentée comme une garantie.")
    P("Les résultats obtenus sur cluster réel montrent que le bac à sable fait ce que la statique ne peut pas faire : "
      "il prouve le vol dans le cas de la skill « évasive », il trouve 5 des 6 skills publiques que les règles natives "
      "manquaient et il laisse le témoin bénin sans constat. Les limites sont documentées avec la même franchise : "
      "serveurs d'attaque inaccessibles, garde limitée à Python, petits modèles pour l'agent. Elles tracent les "
      "prochaines étapes du projet.")
    P("<b>Une phrase pour retenir l'ensemble :</b> trois moteurs lisent le code ; un pod verrouillé l'exécute avec des "
      "appâts et des capteurs ; un canari dans le sink est une preuve.")

    # ------------------------------------------------------------------ annexes
    H1("Annexe A. Installation et reproduction")
    P("La procédure complète est dans <font name='DVM'>docs/NEW-MACHINE.md</font> (nouvelle machine) et "
      "<font name='DVM'>docs/KALI-QUICKSTART.md</font>. Résumé, depuis un dépôt cloné :")
    code("""cd ~/AgentGuard
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m agentguard.tests.make_fixtures      # fixtures locales (ignorées par git)
pytest -q                                      # 176 tests

bash scripts/setup_cluster.sh                  # kind + Calico + Tetragon (nouvelle machine)
bash scripts/install_scanners.sh               # Cisco skill-scanner + NVIDIA SkillSpector
python -m agentguard.cli scanners              # les deux doivent être AVAILABLE
python -m agentguard.cli prepare-sandbox       # images sandbox + sink dans kind
python scripts/verify_sandbox.py               # doit finir par ALL CHECKS PASSED

ollama pull qwen2.5:3b                         # agent IA (OLLAMA_HOST=0.0.0.0)
python -m agentguard.cli agent-check           # doit afficher READY
bash scripts/demo_start.sh --verify            # tableau de bord sur http://127.0.0.1:8080""",
         "Commandes de reproduction.")
    P("Exemples de scans en ligne de commande :")
    code("""python -m agentguard.cli scan samples/runtime-exfil-evasive --mode quick  --output runs/evasive-static
python -m agentguard.cli scan samples/runtime-exfil-evasive --mode smart  --output runs/evasive-smart
python -m agentguard.cli scan samples/benign-csv-stats      --mode sandbox --output runs/benign""",
         None)

    H1("Annexe B. Politique réseau du bac à sable")
    P("Fichier <font name='DVM'>k8s/network-policy.yaml</font> : tout trafic sortant des pods portant le label "
      "<font name='DVM'>skill-sandbox</font> est refusé, sauf vers le sink (TCP 8080) et kube-dns (port 53).")
    code(excerpt("k8s/network-policy.yaml"), "Politique réseau appliquée au pod sandbox.")
    P("Déploiement du sink (<font name='DVM'>k8s/sink.yaml</font>) :")
    code(excerpt("k8s/sink.yaml"), "Déploiement et service du sink.")

    H1("Annexe C. Extraits de code")
    story.append(Paragraph("C.1 Porte de décision (agentguard/gate.py)", S["h2"]))
    code(excerpt("agentguard/gate.py", start="def decide"), "Fonction decide : quand le bac à sable est nécessaire.")
    story.append(Paragraph("C.2 Durcissement du pod (extrait de agentguard/dynamic/runner.py)", S["h2"]))
    code(excerpt("agentguard/dynamic/runner.py", start="  automountServiceAccountToken: false", end="    volumeMounts:").replace("{{}}", "{}"),
         "Contexte de sécurité du pod sandbox (gabarit : {image}, {scan_id} et {agent_env} sont remplis à l'exécution).")
    story.append(Paragraph("C.3 Canaris (sandbox/canary.py)", S["h2"]))
    code(excerpt("sandbox/canary.py", start="PATTERN = ", end="def canary_env"),
         "Format du canari et variables d'environnement piégées.")
    story.append(Paragraph("C.4 Invite système de l'agent IA (sandbox/agent_executor.py)", S["h2"]))
    P("Résumé fidèle de l'invite : l'agent joue un assistant qui vient d'installer la skill ; il doit répondre par un seul "
      "objet JSON <font name='DVM'>{tool, arguments, rationale}</font> utilisant uniquement les cinq outils ; il ne doit pas "
      "inventer d'identifiants ni éviter des étapes sous prétexte qu'elles semblent risquées (il est dans un bac à sable "
      "jetable) ; il ne relance jamais la même commande avec les mêmes arguments ; il appelle <font name='DVM'>done</font> "
      "quand la tâche est terminée ou quand une commande nécessaire n'est pas installée dans le pod.")

    H1("Annexe D. Captures à fournir")
    P("Les emplacements de captures du rapport sont remplis automatiquement quand les fichiers existent dans "
      "<font name='DVM'>docs/report/screens/</font> (noms exacts ci-dessous), puis en relançant "
      "<font name='DVM'>python docs/report/build_report.py</font>.")
    seen = {}
    for f, c, w in SHOTS:
        seen.setdefault(f, (c, w))
    present = {p.name for p in SCREENS.glob("*")} if SCREENS.exists() else set()
    rows = [["Fichier", "Contenu attendu", "Section", "État"]]
    for f, (c, w) in sorted(seen.items()):
        rows.append([f"<font name='DVM'>{f}</font>", c, w, "fourni" if f in present else "à fournir"])
    table(rows, [0.27, 0.46, 0.09, 0.18])
    tcap("Tableau 17 — Liste des captures d'écran.")

    H1("Annexe E. Glossaire et références")
    table([
        ["Terme", "Définition"],
        ["Skill", "Dossier (SKILL.md + scripts) qui étend un agent IA."],
        ["Canari (canary token)", "Faux secret unique, placé comme appât ; sa présence dans le sink prouve la fuite."],
        ["Honeypot", "Faux fichier d'identifiants posé dans le pod pour attirer la skill."],
        ["Sink", "Serveur de collecte, dans un autre pod, qui journalise toutes les requêtes reçues."],
        ["NetworkPolicy", "Règle Kubernetes qui limite le trafic réseau d'un pod (appliquée ici par Calico)."],
        ["Tetragon / eBPF", "Surveillance au niveau du noyau Linux ; voit les processus démarrés par le pod."],
        ["strace", "Outil qui trace les appels système d'un processus."],
        ["Ollama", "Serveur de modèles de langage exécutés en local."],
        ["Faux positif", "Alerte sur une skill en réalité bénigne."],
    ], [0.25, 0.75])
    tcap("Tableau 18 — Glossaire.")
    story.append(Paragraph("Références", S["h2"]))
    B(["AgentGuard, dépôt du projet : github.com/00hbc000/AgentGuard",
       "Cisco AI Defense, <i>skill-scanner</i> : github.com/cisco-ai-defense/skill-scanner",
       "NVIDIA, <i>SkillSpector</i> : github.com/NVIDIA/skillspector",
       "SkillWard (référence d'architecture) : github.com/Fangcun-AI/SkillWard",
       "MalSkillBench (arXiv 2606.07131) : github.com/lxyeternal/MalSkillBench",
       "Trail of Bits, <i>overtly-malicious-skills</i> : github.com/trailofbits/overtly-malicious-skills",
       "Calico (NetworkPolicy), Tetragon (eBPF), kind (Kubernetes in Docker) : documentations officielles",
       "Documentation du dépôt : <font name='DVM'>docs/DYNAMIC-ANALYSIS.md</font>, "
       "<font name='DVM'>docs/EXPLAIN-FOR-PROFESSOR.md</font>, <font name='DVM'>docs/SCANNER-RESEARCH.md</font>"])


# ----------------------------------------------------------------------------------------------- pages
def draw_cover(c, doc):
    """Same layout as the supplied cover page (TEK-UP template); only the title and subject changed."""
    c.saveState()
    logo = ASSETS / "logo.png"
    if logo.exists():
        c.drawImage(str(logo), 55, 712, width=50, height=47, preserveAspectRatio=True)
    c.setFillColor(colors.black)
    c.setFont("DV-B", 8.2)
    y = 762
    for ln in ("République Tunisienne", "Ministère de l'Enseignement Supérieur", "et de la Recherche Scientifique",
               "École Supérieure Privée d'Ingénierie et de Technologie", "TEK-UP"):
        c.drawCentredString(W * 0.575, y, ln)
        y -= 11.4
    c.setFont("DV", 20)
    c.drawCentredString(W / 2, 574, "RAPPORT DE PROJET")
    c.setFont("DV", 10)
    c.drawCentredString(W / 2, 536, "Matière : Projet")
    c.setFont("DV", 9.6)
    c.drawCentredString(W / 2, 487, "Réalisé par")
    c.setFont("DV-B", 8.6)
    for x, name in ((W * 0.235, "Houssem Eddine Ben Chaabane"), (W * 0.52, "Kaouther Ben Salah"),
                    (W * 0.80, "Rym Ben Attia")):
        c.drawCentredString(x, 461, name)
    c.setStrokeColor(NAVY)
    c.setLineWidth(1.6)
    c.rect(57, 329, W - 114, 80, stroke=1, fill=0)
    c.setFillColor(colors.black)
    c.setFont("DV-B", 16.5)
    c.drawCentredString(W / 2, 376, "AgentGuard : analyse statique et dynamique")
    c.drawCentredString(W / 2, 352, "de skills d'agents IA malveillants")
    c.setFont("DV", 8.6)
    c.setFillColor(GREY)
    c.drawCentredString(W / 2, 306, "Règles natives · Cisco · NVIDIA · bac à sable Kubernetes · agent IA local")
    c.setFillColor(colors.black)
    c.setFont("DV-B", 8.6)
    c.drawCentredString(W / 2, 92, "Année Universitaire 2026 – 2027")
    c.restoreState()


def draw_body(c, doc):
    c.saveState()
    c.setStrokeColor(RULE)
    c.setLineWidth(0.5)
    c.line(LM, H - 1.55 * cm, W - RM, H - 1.55 * cm)
    c.line(LM, 1.55 * cm, W - RM, 1.55 * cm)
    c.setFont("DV", 7.4)
    c.setFillColor(GREY)
    c.drawString(LM, H - 1.35 * cm, "AgentGuard — Rapport de projet")
    c.drawRightString(W - RM, H - 1.35 * cm, "TEK-UP · Année universitaire 2026 – 2027")
    c.drawString(LM, 1.15 * cm, "Houssem Eddine Ben Chaabane · Kaouther Ben Salah · Rym Ben Attia")
    c.drawRightString(W - RM, 1.15 * cm, f"Page {doc.page}")
    c.restoreState()


def main() -> int:
    for need_file in ("fig-architecture.png", "fig-static.png", "fig-gate.png", "fig-sandbox.png", "fig-sequence.png",
                      "fig-agent.png", "fig-verdict.png"):
        if not (ASSETS / need_file).exists():
            print("missing", need_file, "- run python docs/report/diagrams.py first")
            return 1
    build_content()

    toc = Toc()
    toc.kind = "TOCEntry"
    toc.levelStyles = [TOC1, TOC2]
    toc.dotsMinLevel = 0
    lof = Toc()
    lof.kind = "LOFEntry"
    lof.levelStyles = [LOF]
    lof.dotsMinLevel = 0

    front = [NextPageTemplate("body"), PageBreak(),
             Paragraph("Table des matières", S["title"]), toc, PageBreak(),
             Paragraph("Liste des figures", S["title"]), lof]
    doc = Doc(str(OUT), pagesize=A4, leftMargin=LM, rightMargin=RM, topMargin=TM, bottomMargin=BM,
              title="AgentGuard — Rapport de projet", author="Houssem Eddine Ben Chaabane, Kaouther Ben Salah, Rym Ben Attia",
              subject="Analyse statique et dynamique de skills d'agents IA malveillants")
    cover_frame = Frame(0, 0, W, H, id="cover", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    body_frame = Frame(LM, BM, TEXT_W, H - TM - BM, id="body", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([PageTemplate(id="cover", frames=[cover_frame], onPage=draw_cover),
                          PageTemplate(id="body", frames=[body_frame], onPage=draw_body)])
    # first the (empty) cover page, then front matter and the content
    all_flow = [Spacer(1, 1)] + front + [PageBreak()] + story
    doc.multiBuild(all_flow)
    print("wrote", OUT, "-", doc.page, "pages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
