from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_product_site_has_pages_safe_entrypoints() -> None:
    index = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    site_js = (ROOT / "docs" / "site.js").read_text(encoding="utf-8")
    explorer = (ROOT / "docs" / "case-explorer" / "app.js").read_text(encoding="utf-8")
    assert 'href="./case-explorer/?case=powershell-network"' in index
    assert 'src="site.js"' in index and 'href="site.css"' in index
    assert "./examples/demo-cases/catalog.json" in site_js
    assert "../examples/demo-cases/catalog.json" in explorer
    assert "innerHTML" not in site_js + explorer
    assert "dangerouslySetInnerHTML" not in site_js + explorer
    assert "<script src=\"https://" not in index + explorer


def test_case_explorer_has_all_required_evidence_views() -> None:
    index = (ROOT / "docs" / "case-explorer" / "index.html").read_text(encoding="utf-8")
    for marker in ("detection-context", "collection-plan", "completeness", "health", "process-tree", "correlation", "timeline", "findings", "attack-context", "integrity-grid", "custody", "limitations"):
        assert f'id="{marker}"' in index
