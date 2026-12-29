"""Build a static site from the reviewed public export. Requires Python Markdown and BeautifulSoup."""
import argparse
from html import escape
import os
from pathlib import Path
import re
import shutil
from urllib.parse import unquote, urlsplit

from bs4 import BeautifulSoup
import markdown

SECTIONS = {
    "Start here": {
        "docs/quickstart.md": "First run",
        "docs/dashboard.md": "Using the dashboard",
        "docs/privacy.md": "Privacy and storage",
        "docs/daily-report.md": "Daily reports",
        "docs/ad-privacy.md": "Ads and tracking",
        "docs/diagram-placement.md": "Remote dashboards",
    },
    "Install on a router": {
        "packaging/openwrt/START-HERE.md": "Setup wizard",
        "packaging/opnsense/README.md": "OPNsense",
        "packaging/openwrt/glinet/README.md": "GL.iNet",
        "packaging/openwrt/README.md": "OpenWrt",
        "packaging/openwrt/glinet/INSTALL.md": "GL.iNet offline updates",
        "packaging/openwrt/lab/INSTALL.md": "OpenWrt automation",
    },
    "Run and maintain": {
        "docs/11-operator.md": "Heavy operator guide",
        "docs/optional-engines.md": "Optional inspection engines",
        "docs/heavy-reference.md": "Heavy reference",
        "docs/10-packet-rules.md": "Packet rules",
        "packaging/pihole/README.md": "Pi-hole integration",
        "docs/06-integrations.md": "Network policies",
    },
    "Technical reference": {
        "docs/03-data.md": "Traffic accounting",
        "docs/04-api.md": "HTTP API",
        "docs/05-interface.md": "Interface design",
        "packaging/heavy/README.md": "Engine build",
        "packaging/openwrt/wizard/README.md": "Installer build",
        "packaging/openwrt/lab/README.md": "OpenWrt feeds",
    },
}


def render(title, nav, content):
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)} · Wirehound</title><link rel="stylesheet" href="guide.css">
<header><a href="../index.html"><img src="hound.svg" alt="" width="35"> Wirehound</a>
<a href="index.html">Guides</a><a href="../index.html#start">Get started</a></header>
<main>{nav}<article>{content}<footer><a href="index.html">All guides</a><a href="#">Back to top ↑</a></footer></article></main></html>"""


def build(root, site):
    # Only use the public export. Never copy arbitrary private checkout paths.
    root = root.resolve()
    if (root / "STATUS.md").exists() or (root / ".project").exists():
        raise ValueError("Use the reviewed public export")
    tour = (root / "docs/index.html").read_text()
    output = site / "guides"
    output.mkdir(parents=True)
    (site / ".nojekyll").touch()
    downloads = root / "docs/releases/router-setup"
    shutil.copytree(downloads if downloads.is_dir() else root / "releases/router-setup", site / "releases/router-setup")
    shutil.copyfile(root / "web/hound.svg", output / "hound.svg")
    shutil.copyfile(Path(__file__).with_name("guide.css"), output / "guide.css")
    tour = tour.replace("../releases/router-setup/", "releases/router-setup/")
    (site / "index.html").write_text(tour.replace('href="dashboard.md"', 'href="guides/index.html"'))
    pages = {root / p: p[:-3].replace("/", "-").removeprefix("docs-") + ".html"
             for group in SECTIONS.values() for p in group}
    sections = []
    for title, group in SECTIONS.items():
        links = "".join(f'<a href="{pages[root / p]}">{label}</a>' for p, label in group.items())
        sections.append(f"<section><h2>{title}</h2>{links}</section>")
    intro = '<p class="label">Wirehound guides</p><h1>What do you want to do?</h1>'
    intro += '<p><a href="https://github.com/Schecken/Wirehound/releases/latest">Download the latest release and verify your files →</a></p>'
    intro += '<p><a href="optional-engines.html">Download optional nDPI and Suricata plugins →</a></p>'
    featured = [
        ("dashboard", "wires", "Find your devices"),
        ("daily-report", "guide/lagoon", "Compare traffic"),
        ("privacy", "guide/incidents", "Review privacy"),
    ]
    intro += '<div class="featured">' + "".join(
        f'<a href="{slug}.html"><img src="files/docs/showcase/{image}.png" alt="">{label} →</a>'
        for slug, image, label in featured
    ) + "</div>"
    (output / "index.html").write_text(render("Guides", "", intro + '<div class="grid">' + "".join(sections) + "</div>"))
    for source, name in pages.items():
        doc = BeautifulSoup(markdown.markdown(source.read_text(), extensions=["tables", "fenced_code", "sane_lists"]), "html.parser")
        if not doc.select_one("img[alt]"):
            raise ValueError(f"Missing illustration in {source.name}")
        seen = set()
        for h in doc.select("h1,h2,h3,h4,h5,h6"):
            slug = re.sub(r"[^\w -]", "", h.get_text().strip().lower()).replace(" ", "-")
            unique = slug
            i = 0
            while unique in seen:
                i += 1
                unique = f"{slug}-{i}"
            seen.add(unique)
            h["id"] = unique
        for tag in doc.select("a[href],img[src]"):
            attr = "href" if tag.name == "a" else "src"
            link = urlsplit(tag[attr])
            if link.scheme in ("https", "http", "mailto") and attr == "href":
                continue
            if link.netloc or link.scheme:
                raise ValueError(tag[attr])
            if not link.path:
                continue
            target = (source.parent / unquote(link.path)).resolve(strict=True)
            rel = target.relative_to(root)
            if target in pages:
                dest = output / pages[target]
            elif str(rel) in ("docs/index.html", "README.md"):
                dest = site / "index.html"
            elif rel.parts[0] == "releases":
                dest = site / rel
            else:
                if rel != Path("LICENSE") and target.suffix not in (".png", ".jpg", ".svg", ".service", ".sha256", ".yaml", ".sh", ".json", ".toml", ".timer", ".go", ".tsv", ".txt", ".ndjson", ".rules"):
                    raise ValueError(rel)
                dest = output / "files" / rel
                # A Pages preview inside the checkout must not create incomplete Go packages.
                if rel == Path("LICENSE"):
                    dest = dest.with_suffix(".txt")
                if target.suffix == ".go":
                    dest = dest.with_suffix(".go.txt")
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(target, dest)
            tag[attr] = os.path.relpath(dest, output) + ("#" + link.fragment if link.fragment else "")
            if attr == "src" and not tag.find_parent("a"):
                tag.wrap(doc.new_tag("a", href=tag[attr], title="Open full-size screenshot"))
                tag["loading"] = "lazy"
        for table in doc.select("table"):
            table.wrap(doc.new_tag("div", attrs={"class": "scroll", "tabindex": "0"}))
        toc = "".join(f'<a href="#{h["id"]}">{escape(h.get_text())}</a>' for h in doc.select("h2"))
        nav = '<nav><a href="index.html">← All guides</a><div class="toc">' + toc + '</div><details><summary>On this page</summary>' + toc + '</details></nav>' if toc else ""
        if not toc:
            nav = '<nav><a href="index.html">← All guides</a></nav>'
        (output / name).write_text(render(doc.h1.get_text(), nav, str(doc)))
    validate(site)


def validate(site):
    ids = {}
    links = []
    for path in site.rglob("*.html"):
        doc = BeautifulSoup(path.read_text(), "html.parser")
        ids[path.resolve()] = {t["id"] for t in doc.select("[id]")}
        for tag in doc.select("a[href],img[src],link[href]"):
            link = urlsplit(tag.get("href") or tag.get("src"))
            if not link.scheme and not link.netloc:
                links.append((path, (path.parent / unquote(link.path)).resolve() if link.path else path.resolve(), unquote(link.fragment)))
    errors = [(p.name, t.name, f) for p, t, f in links if not t.is_relative_to(site.resolve()) or not t.is_file()
              or (f and f not in ids.get(t, set()))]
    if errors:
        raise ValueError(errors)
    print(len(ids), "pages,", len(links), "local links verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    build(args.export, args.destination)
