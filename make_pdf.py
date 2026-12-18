import pathlib
import markdown

src = pathlib.Path("report/report.md")
body = markdown.markdown(src.read_text(encoding="utf-8"), extensions=["tables", "fenced_code"])
css = """
body { font-family: -apple-system, Helvetica, Arial, sans-serif; max-width: 800px; margin: 40px auto; line-height: 1.5; color: #222; }
h1 { border-bottom: 2px solid #333; padding-bottom: 6px; }
h2 { margin-top: 28px; color: #1a3a6b; }
table { border-collapse: collapse; width: 100%; margin: 10px 0; }
th, td { border: 1px solid #999; padding: 6px 10px; text-align: left; font-size: 14px; word-break: break-word; }
th { background: #eee; }
blockquote { border-left: 4px solid #c00; margin: 12px 0; padding: 4px 12px; background: #fff3f3; }
"""
html = "<!doctype html><html><head><meta charset='utf-8'><title>Report</title><style>" + css + "</style></head><body>" + body + "</body></html>"
pathlib.Path("report/report.html").write_text(html, encoding="utf-8")
print("Created report/report.html")
