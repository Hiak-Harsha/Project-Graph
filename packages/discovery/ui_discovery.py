"""
Phase: UI, PAGE, ROUTE, FORM & INPUT DISCOVERY (spec Milestone 1 §10-12)

Extracts:
1. UI interactive elements (Button, IconButton, ActionButton, DialogTrigger, Link, Tab, Modal) -> NodeType.UI_ELEMENT
2. Web Pages and Views (files under pages/, views/, routes/, app/) -> NodeType.PAGE
3. Client-Side Routes (<Route path="..." />, <Link to="..." />) -> NodeType.ROUTE
4. Forms (<form onSubmit=...>) -> NodeType.FORM
5. Input Controls (<input>, <select>, <textarea>) -> NodeType.INPUT

Maintains handler references and ensures inputs inside forms are not falsely flagged as dead buttons.
"""
from __future__ import annotations

import re
from pathlib import Path

from packages.project_graph.models import GraphNode, NodeType, next_id
from packages.project_graph.store import ProjectGraph

BUTTON_PATTERN = re.compile(
    r"<(?:button|Button|IconButton|CustomButton|SubmitButton|PrimaryButton|SecondaryButton|ActionButton|DialogTrigger)\b([^>]*)>(.*?)</(?:button|Button|IconButton|CustomButton|SubmitButton|PrimaryButton|SecondaryButton|ActionButton|DialogTrigger)>",
    re.IGNORECASE | re.DOTALL,
)
BUTTON_SELF_CLOSING = re.compile(
    r"<(?:Button|IconButton|CustomButton|SubmitButton|PrimaryButton|SecondaryButton|ActionButton|DialogTrigger)\b([^>]*?)/?>",
    re.IGNORECASE,
)
LINK_PATTERN = re.compile(
    r"<(?:a|Link|NavLink|RouteLink)\b([^>]*)>(.*?)</(?:a|Link|NavLink|RouteLink)>",
    re.IGNORECASE | re.DOTALL,
)
FORM_PATTERN = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
INPUT_PATTERN = re.compile(r"<(?:input|TextInput|SearchInput)\b([^>]*)/?>", re.IGNORECASE)
TEXTAREA_PATTERN = re.compile(r"<(?:textarea|TextArea)\b([^>]*)>(.*?)</(?:textarea|TextArea)>", re.IGNORECASE | re.DOTALL)
SELECT_PATTERN = re.compile(r"<(?:select|Select|Dropdown)\b([^>]*)>(.*?)</(?:select|Select|Dropdown)>", re.IGNORECASE | re.DOTALL)
ROUTE_TAG_PATTERN = re.compile(r"<Route\b([^>]*)/?>", re.IGNORECASE)

HANDLER_ATTR = re.compile(
    r"(?:onClick|onSubmit|onChange|onSelect|onKeyDown|onPress|handleClick|handleSubmit)\s*=\s*(?:{([^}]+)}|\"([^\"]+)\"|'([^']+)')",
    re.IGNORECASE,
)
DISABLED_ATTR = re.compile(r"\b(?:disabled|isDisabled|aria-disabled=[\"'{]true)\b", re.IGNORECASE)
HREF_ATTR = re.compile(r"(?:href|to|path)\s*=\s*(?:{([^}]+)}|\"([^\"]+)\"|'([^']+)')", re.IGNORECASE)
NAME_ATTR = re.compile(r"name=[\"']([^\"']+)[\"']", re.IGNORECASE)
TYPE_ATTR = re.compile(r"type=[\"']([^\"']+)[\"']", re.IGNORECASE)
PLACEHOLDER_ATTR = re.compile(r"placeholder=[\"']([^\"']+)[\"']", re.IGNORECASE)
LABEL_TAG_STRIP = re.compile(r"<[^>]+>")


def _clean_label(inner: str) -> str:
    text = LABEL_TAG_STRIP.sub(" ", inner).strip()
    text = re.sub(r"\s+", " ", text)
    return text[:60] if text else ""


def _extract_jsx_elements(text: str, tag_names: tuple[str, ...]) -> list[tuple[int, str, str]]:
    """
    Scan JSX/HTML tags while respecting {...} expression braces and string quotes
    so arrow functions like onClick={() => fn()} do not prematurely close the tag.
    Returns list of (start_pos, attrs, inner).
    """
    tag_re = re.compile(r"<(" + "|".join(tag_names) + r")\b", re.IGNORECASE)
    results: list[tuple[int, str, str]] = []
    n = len(text)
    for m in tag_re.finditer(text):
        start_pos = m.start()
        tag_used = m.group(1)
        i = m.end()
        brace_depth = 0
        quote: str | None = None
        escaped = False
        self_closing = False
        tag_end = -1
        while i < n:
            ch = text[i]
            if escaped:
                escaped = False
            elif quote:
                if ch == "\\" and quote != "`":
                    escaped = True
                elif ch == quote:
                    quote = None
            else:
                if ch in ('"', "'", "`"):
                    quote = ch
                elif ch == "{":
                    brace_depth += 1
                elif ch == "}":
                    brace_depth = max(0, brace_depth - 1)
                elif ch == ">" and brace_depth == 0:
                    if i > m.end() and text[i - 1] == "/":
                        self_closing = True
                        tag_end = i - 1
                    else:
                        tag_end = i
                    break
            i += 1
        if tag_end == -1:
            continue
        attrs = text[m.end():tag_end]
        if self_closing:
            results.append((start_pos, attrs, ""))
            continue
        close_re = re.compile(rf"</{re.escape(tag_used)}\s*>", re.IGNORECASE)
        cm = close_re.search(text, tag_end + 1)
        inner = text[tag_end + 1:cm.start()] if cm else ""
        results.append((start_pos, attrs, inner))
    return results


def _collect_js_wiring(files: list[Path]) -> dict[str, set[str]]:
    """Collect element IDs, CSS classes, and data-* attributes wired to JS/TS event listeners."""
    wired_ids: set[str] = set()
    wired_classes: set[str] = set()
    wired_attrs: set[str] = set()
    delegated_files: set[str] = set()

    id_re = re.compile(r"(?:getElementById|querySelector(?:All)?)\(\s*['\"`]#?([A-Za-z0-9_-]+)['\"`]")
    cls_re = re.compile(r"(?:querySelector(?:All)?|closest)\(\s*['\"`]\.([A-Za-z0-9_-]+)")
    attr_re = re.compile(r"(?:closest|querySelector(?:All)?)\(\s*['\"`]\[([A-Za-z0-9_-]+)")
    click_re = re.compile(r"addEventListener\(\s*['\"`](?:click|submit|change|input)['\"`]|(?:\.onclick|\.onsubmit)\s*=", re.IGNORECASE)

    for p in files:
        if p.suffix.lower() not in {".js", ".ts", ".jsx", ".tsx"}:
            continue
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for m in id_re.finditer(content):
            wired_ids.add(m.group(1))
        for m in cls_re.finditer(content):
            wired_classes.add(m.group(1))
        for m in attr_re.finditer(content):
            wired_attrs.add(m.group(1).lower())
        if click_re.search(content):
            delegated_files.add(str(p.resolve()))
    return {
        "ids": wired_ids,
        "classes": wired_classes,
        "attrs": wired_attrs,
        "delegated_files": delegated_files,
    }


def _discover_in_file(path: Path, rel_name: str, graph: ProjectGraph, js_wiring: dict[str, set[str]] | None = None) -> list[GraphNode]:
    out: list[GraphNode] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return out

    # 1. Page Discovery (Files under pages/, views/, routes/, or app/)
    norm_rel = rel_name.replace("\\", "/").lower()
    if any(seg in norm_rel for seg in ("/pages/", "/views/", "/routes/", "app/page.", "app/layout.")):
        page_name = path.stem
        if page_name.lower() not in ("index", "_app", "_document", "page", "layout"):
            p_label = page_name
        else:
            p_label = Path(norm_rel).parent.name or page_name
        page_node = GraphNode(
            id=next_id(NodeType.PAGE),
            node_type=NodeType.PAGE,
            name=f"Page: {p_label}",
            metadata={"file": rel_name, "route_path": f"/{p_label.lower()}" if p_label != "index" else "/"},
        )
        graph.add_node(page_node)
        out.append(page_node)

    # 2. Client-Side Routes (<Route path="..." element={...} />)
    for rm in ROUTE_TAG_PATTERN.finditer(text):
        rattrs = rm.group(1) or ""
        pm = HREF_ATTR.search(rattrs)
        rpath = pm.group(1) or pm.group(2) or pm.group(3) if pm else "/"
        route_node = GraphNode(
            id=next_id(NodeType.ROUTE),
            node_type=NodeType.ROUTE,
            name=f"Route: {rpath}",
            metadata={"file": rel_name, "path": rpath, "line": text[: rm.start()].count("\n") + 1},
        )
        graph.add_node(route_node)
        out.append(route_node)

    # 3. Forms (<form>)
    for fm in FORM_PATTERN.finditer(text):
        fattrs = fm.group(1) or ""
        hm = HANDLER_ATTR.search(fattrs)
        hname = hm.group(1) or hm.group(2) or hm.group(3) if hm else None
        form_node = GraphNode(
            id=next_id(NodeType.FORM),
            node_type=NodeType.FORM,
            name=f"Form: {path.stem}Form",
            metadata={"file": rel_name, "handler_name": hname, "line": text[: fm.start()].count("\n") + 1},
        )
        graph.add_node(form_node)
        out.append(form_node)

    # 4. Inputs (<input>, <textarea>, <select>)
    for inp_pattern, inp_kind in [(INPUT_PATTERN, "INPUT"), (TEXTAREA_PATTERN, "TEXTAREA"), (SELECT_PATTERN, "SELECT")]:
        for im in inp_pattern.finditer(text):
            iattrs = im.group(1) or ""
            nm = NAME_ATTR.search(iattrs)
            tm = TYPE_ATTR.search(iattrs)
            pm = PLACEHOLDER_ATTR.search(iattrs)
            name_val = nm.group(1) if nm else (pm.group(1) if pm else f"anon_{inp_kind.lower()}")
            input_type = tm.group(1) if tm else ("text" if inp_kind == "INPUT" else inp_kind.lower())

            # Check if input is submit button
            if input_type.lower() == "submit":
                continue

            input_node = GraphNode(
                id=next_id(NodeType.INPUT),
                node_type=NodeType.INPUT,
                name=f"Input: {name_val} ({input_type})",
                metadata={
                    "file": rel_name,
                    "field_name": name_val,
                    "input_type": input_type,
                    "placeholder": pm.group(1) if pm else None,
                    "line": text[: im.start()].count("\n") + 1,
                },
            )
            graph.add_node(input_node)
            out.append(input_node)

    # 5. Interactive UI Elements (Buttons, Action Controls, Navigation Links)
    seen_positions: set[int] = set()
    button_tags = (
        "button", "Button", "IconButton", "CustomButton", "SubmitButton",
        "PrimaryButton", "SecondaryButton", "ActionButton", "DialogTrigger",
    )
    link_tags = ("a", "Link", "NavLink", "RouteLink")

    extracted_items: list[tuple[int, str, str, str]] = []
    for pos, attrs, inner in _extract_jsx_elements(text, button_tags):
        extracted_items.append((pos, attrs, inner, "BUTTON"))
    for pos, attrs, inner in _extract_jsx_elements(text, link_tags):
        extracted_items.append((pos, attrs, inner, "LINK"))

    for pos, attrs, inner, kind in extracted_items:
            if pos in seen_positions:
                continue
            seen_positions.add(pos)

            handler_match = HANDLER_ATTR.search(attrs)
            disabled_match = DISABLED_ATTR.search(attrs)
            href_match = HREF_ATTR.search(attrs)
            type_match = TYPE_ATTR.search(attrs)

            handler_name = None
            if handler_match:
                handler_name = (
                    handler_match.group(1)
                    or handler_match.group(2)
                    or handler_match.group(3)
                    or ""
                ).strip()
            elif re.search(r"(?:onClick|onSubmit|onChange|onSelect|onKeyDown|onPress|handleClick|handleSubmit)\s*=\s*\{", attrs, re.IGNORECASE):
                handler_name = "inline_jsx_handler"

            href_target = None
            if href_match:
                href_target = (
                    href_match.group(1)
                    or href_match.group(2)
                    or href_match.group(3)
                    or ""
                ).strip()

            line_no = text[:pos].count("\n") + 1

            label = _clean_label(inner)
            if not label:
                aria_m = re.search(r"aria-label=[\"']([^\"']+)[\"']", attrs, re.IGNORECASE)
                title_m = re.search(r"title=[\"']([^\"']+)[\"']", attrs, re.IGNORECASE)
                name_m = re.search(r"name=[\"']([^\"']+)[\"']", attrs, re.IGNORECASE)
                if aria_m:
                    label = aria_m.group(1)
                elif title_m:
                    label = title_m.group(1)
                elif name_m:
                    label = name_m.group(1)
                else:
                    label = f"(anonymous {kind.lower()})"

            has_handler = bool(handler_name) or bool(href_target and href_target != "#" and href_target != "")

            if not has_handler and js_wiring:
                id_m = re.search(r"\bid\s*=\s*[\"']([^\"']+)[\"']", attrs, re.IGNORECASE)
                if id_m and id_m.group(1) in js_wiring["ids"]:
                    has_handler = True
                    handler_name = f"js:#{id_m.group(1)}"
                if not has_handler:
                    cls_m = re.search(r"\bclass\s*=\s*[\"']([^\"']+)[\"']", attrs, re.IGNORECASE)
                    if cls_m:
                        for cls_tok in cls_m.group(1).split():
                            if cls_tok in js_wiring["classes"]:
                                has_handler = True
                                handler_name = f"js:.{cls_tok}"
                                break
                if not has_handler:
                    for data_m in re.finditer(r"\b(data-[a-z0-9_-]+)\s*=", attrs, re.IGNORECASE):
                        if data_m.group(1).lower() in js_wiring["attrs"] or "dataset" in str(attrs).lower():
                            has_handler = True
                            handler_name = f"js:{data_m.group(1)}"
                            break
                if not has_handler and path.suffix.lower() in {".js", ".ts"} and str(path.resolve()) in js_wiring["delegated_files"]:
                    has_handler = True
                    handler_name = "js:delegated_click"

            # Submit buttons in forms inherit form submission
            if type_match and type_match.group(1).lower() == "submit" and not has_handler:
                has_handler = bool(re.search(r"onSubmit\s*=", text, re.IGNORECASE))
                if has_handler:
                    handler_name = "form.onSubmit"

            node = GraphNode(
                id=next_id(NodeType.UI_ELEMENT),
                node_type=NodeType.UI_ELEMENT,
                name=f"{kind}: {label}",
                metadata={
                    "element_type": kind,
                    "label": label,
                    "file": rel_name,
                    "line": line_no,
                    "handler_name": handler_name,
                    "href_target": href_target,
                    "has_handler": has_handler,
                    "is_disabled": bool(disabled_match),
                    "has_loading_feedback": bool(re.search(r"(?:loading|isPending|spinner|disabled={loading)", text, re.IGNORECASE)),
                    "has_error_feedback": bool(re.search(r"(?:error|toast|alert|setError|isError)", text, re.IGNORECASE)),
                },
            )
            graph.add_node(node)
            out.append(node)

    return out


def discover_ui_elements(root: Path, graph: ProjectGraph) -> list[GraphNode]:
    results: list[GraphNode] = []
    extensions = {".tsx", ".jsx", ".vue", ".svelte", ".html", ".js", ".ts"}
    candidate_files: list[Path] = []

    for p in root.rglob("*"):
        if p.is_file() and p.suffix.lower() in extensions:
            if any(part in ("node_modules", ".git", "dist", "build", ".next", "__pycache__", ".venv", "venv") for part in p.parts):
                continue
            candidate_files.append(p)

    js_wiring = _collect_js_wiring(candidate_files)
    for p in candidate_files:
        rel_path = str(p.relative_to(root)).replace("\\", "/")
        elements = _discover_in_file(p, rel_path, graph, js_wiring=js_wiring)
        results.extend(elements)

    return results
