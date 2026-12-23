#!/usr/bin/env python3
"""Capture the current browser page into the live map: its controls, frames and loaded JavaScript chunks."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse

_AGENT_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _AGENT_DIR.parent
if _PROJECT_ROOT.as_posix() not in (p.as_posix() for p in map(Path, sys.path)):
    sys.path.insert(0, _PROJECT_ROOT.as_posix())

from agents.live_map import (  # noqa: E402
    DOM_CONTROL_CONSTRAINT_DEFAULTS,
    DOM_CONTROL_KINDS,
    DOM_CONTROL_SCHEMA,
    SURFACE_NODE_KINDS,
    SURFACE_NODE_SCHEMA,
    next_dom_control_id,
    normalize_constraints,
    normalize_method,
    normalize_path,
    route_identity,
    slug,
    surface_node_id,
    utc_now,
    write_surface_bundle,
)
from agents.surface_index.schema import control_takes_value  # noqa: E402

_BROWSER_SCRIPTS = _PROJECT_ROOT / "skills" / "chromium-test" / "scripts"
RECEIPT_ROW_LIMIT = 40

ARIA_WIDGET_ROLES = {
    "button",
    "link",
    "textbox",
    "searchbox",
    "combobox",
    "checkbox",
    "radio",
    "switch",
    "tab",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "option",
    "slider",
    "spinbutton",
    "listbox",
    "treeitem",
    "gridcell",
    "columnheader",
    "rowheader",
}

CAPTURE_JS = r"""(options) => {
  const opts = options || {};
  const includeSnapshot = !!opts.include_snapshot;
  const ARIA_ROLES = new Set([
    "button", "link", "textbox", "searchbox", "combobox", "checkbox", "radio",
    "switch", "tab", "menuitem", "menuitemcheckbox", "menuitemradio", "option",
    "slider", "spinbutton", "listbox", "treeitem", "gridcell", "columnheader",
    "rowheader"
  ]);
  const controls = [];
  const gaps = [];
  const scripts = new Set();
  const documentUrls = new Set();
  const seenDocs = new Set();
  let ordinal = 0;

  const normalizeText = (value) => String(value || "").replace(/\s+/g, " ").trim();
  const attr = (el, name) => {
    if (!el || typeof el.getAttribute !== "function") return null;
    const value = el.getAttribute(name);
    if (value === null || value === "") return null;
    return value;
  };
  const cssEscape = (value) => {
    const text = String(value);
    try {
      if (window.CSS && typeof window.CSS.escape === "function") return window.CSS.escape(text);
    } catch (error) {}
    return text.replace(/[^a-zA-Z0-9_-]/g, (ch) => "\\" + ch);
  };
  const attrEscape = (value) =>
    String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\a ");

  const isVisible = (el) => {
    try {
      const view = el.ownerDocument && el.ownerDocument.defaultView;
      const style = view && view.getComputedStyle ? view.getComputedStyle(el) : null;
      if (style) {
        if (
          style.display === "none" ||
          style.visibility === "hidden" ||
          style.visibility === "collapse" ||
          parseFloat(style.opacity) === 0
        ) {
          return false;
        }
      }
      const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
      return !!rect && rect.width > 0 && rect.height > 0;
    } catch (error) {
      return false;
    }
  };

  const selectorFor = (el) => {
    const parts = [];
    let cur = el;
    const doc = el.ownerDocument;
    while (cur && cur.nodeType === 1 && cur !== doc.documentElement && cur !== doc.body) {
      let part = cur.tagName.toLowerCase();
      const domId = attr(cur, "id");
      if (domId) {
        part += "#" + cssEscape(domId);
      } else {
        const name = attr(cur, "name");
        if (name) part += '[name="' + attrEscape(name) + '"]';
        const testid = attr(cur, "data-testid");
        if (testid) part += '[data-testid="' + attrEscape(testid) + '"]';
      }
      const parent = cur.parentElement;
      const siblings = (parent || cur.parentNode || {}).children;  // parentNode: top of a shadow root
      if (siblings) {
        const sameTag = Array.from(siblings).filter(
          (child) => child.tagName === cur.tagName
        );
        if (sameTag.length > 1) {
          part += ":nth-of-type(" + (sameTag.indexOf(cur) + 1) + ")";
        }
      }
      parts.unshift(part);
      cur = parent;
    }
    return parts.length ? parts.join(" > ") : el.tagName.toLowerCase();
  };

  const isEditable = (el) => {
    if (!el || typeof el.getAttribute !== "function") return false;
    const value = el.getAttribute("contenteditable");
    return value !== null && value.toLowerCase() !== "false";
  };

  const implicitRole = (el, tag, inputType) => {
    if (tag === "input") {
      switch (inputType) {
        case "button":
        case "submit":
        case "reset":
        case "image":
          return "button";
        case "checkbox":
          return "checkbox";
        case "radio":
          return "radio";
        case "range":
          return "slider";
        case "number":
          return "spinbutton";
        case "search":
          return "searchbox";
        case "email":
        case "tel":
        case "text":
        case "url":
        case "password":
        case "date":
        case "datetime-local":
        case "month":
        case "time":
        case "week":
          return "textbox";
        case "hidden":
          return null;
        default:
          return "textbox";
      }
    }
    if (tag === "textarea") return "textbox";
    if (tag === "select") return el.multiple ? "listbox" : "combobox";
    if (tag === "button") return "button";
    if (tag === "a") return el.hasAttribute("href") ? "link" : null;
    if (tag === "summary") return "button";
    if (isEditable(el)) return "textbox";
    return null;
  };

  const labelFor = (el, tag, role) => {
    const ariaLabel = attr(el, "aria-label");
    if (ariaLabel) {
      const value = normalizeText(ariaLabel);
      if (value) return value;
    }
    const labelledBy = attr(el, "aria-labelledby");
    if (labelledBy && el.ownerDocument && el.ownerDocument.getElementById) {
      const text = labelledBy
        .split(/\s+/)
        .map((id) => {
          const node = el.ownerDocument.getElementById(id);
          return node ? node.innerText || node.textContent || "" : "";
        })
        .filter(Boolean)
        .join(" ");
      const value = normalizeText(text);
      if (value) return value;
    }
    try {
      if (el.labels && el.labels.length) {
        const text = Array.from(el.labels)
          .map((node) => node.innerText || node.textContent || "")
          .join(" ");
        const value = normalizeText(text);
        if (value) return value;
      }
    } catch (error) {}
    if (
      ["button", "a", "summary"].includes(tag) ||
      ["button", "link", "tab", "menuitem", "option", "checkbox", "radio", "switch"].includes(role)
    ) {
      const value = normalizeText(el.innerText || el.textContent || "");
      if (value) return value;
    }
    const inputType = (attr(el, "type") || "").toLowerCase();
    if (tag === "input" && ["submit", "button", "reset"].includes(inputType)) {
      const value = normalizeText(attr(el, "value"));
      if (value) return value;
    }
    return null;
  };

  const constraintsFor = (el, tag) => {
    const intOrNull = (value) => {
      if (value === null || value === undefined || value === "") return null;
      const parsed = Number(value);
      return Number.isFinite(parsed) ? Math.trunc(parsed) : null;
    };
    return {
      required: el.required === true || (attr(el, "aria-required") || "").toLowerCase() === "true",
      readonly: el.readOnly === true || (attr(el, "aria-readonly") || "").toLowerCase() === "true",
      disabled: el.disabled === true || (attr(el, "aria-disabled") || "").toLowerCase() === "true",
      maxlength: intOrNull(attr(el, "maxlength")),
      pattern: attr(el, "pattern"),
      autocomplete: attr(el, "autocomplete"),
      inputmode: attr(el, "inputmode"),
      min: attr(el, "min"),
      max: attr(el, "max"),
      step: attr(el, "step"),
    };
  };

  const collectScripts = (doc) => {
    try {
      doc.querySelectorAll("script[src]").forEach((node) => {
        const src = node.src || node.getAttribute("src");
        if (src) scripts.add(src);
      });
    } catch (error) {}
    try {
      const view = doc.defaultView;
      const perf = view && view.performance;
      if (perf && typeof perf.getEntriesByType === "function") {
        for (const entry of perf.getEntriesByType("navigation")) documentUrls.add(entry.name);
        for (const entry of perf.getEntriesByType("resource")) {
          if (!entry || !entry.name) continue;
          if (entry.initiatorType === "script" || /\.[cm]?js(?:[?#]|$)/i.test(entry.name)) {
            scripts.add(entry.name);
          }
        }
      }
    } catch (error) {}
  };

  const walkDocument = (doc, frameLabel) => {
    if (!doc || seenDocs.has(doc)) return;
    seenDocs.add(doc);
    if (doc.location) documentUrls.add(doc.location.href);
    collectScripts(doc);

    const visit = (el, currentFrame, shadowPath) => {
      if (!el || el.nodeType !== 1) return;
      const docForElement = el.ownerDocument || doc;
      const tag = el.tagName.toLowerCase();
      if (tag === "script") {
        const src = el.src || attr(el, "src");
        if (src) scripts.add(src);
      }
      const explicitRoleValue = attr(el, "role");
      const explicitRole = explicitRoleValue
        ? explicitRoleValue.trim().split(/\s+/)[0].toLowerCase()
        : null;
      const inputType = tag === "input" ? (attr(el, "type") || "text").toLowerCase() : null;
      const role = explicitRole || implicitRole(el, tag, inputType);

      let kind = null;
      if (tag === "input") kind = "input";
      else if (tag === "textarea") kind = "textarea";
      else if (tag === "select") kind = "select";
      else if (tag === "button") kind = "button";
      else if (tag === "a" && el.hasAttribute("href")) kind = "link";
      else if (tag === "summary") kind = "summary";
      else if (tag === "canvas") kind = "canvas";
      else if (isEditable(el)) kind = "contenteditable";
      else if (explicitRole && ARIA_ROLES.has(explicitRole)) kind = "aria_widget";

      if (kind) {
        controls.push({
          kind,
          tag,
          type: inputType,
          role,
          name: attr(el, "name"),
          id: el.id || null,
          data_testid: attr(el, "data-testid"),
          label: labelFor(el, tag, role),
          placeholder: attr(el, "placeholder"),
          selector: selectorFor(el),
          frame: currentFrame,
          shadow_path: shadowPath.slice(),
          visible: isVisible(el),
          ordinal: ordinal++,
          constraints: constraintsFor(el, tag),
        });
      }

      if (el.shadowRoot) {
        const hostSelector = selectorFor(el);
        const nextShadowPath = shadowPath.concat([hostSelector]);
        for (const child of Array.from(el.shadowRoot.children || [])) {
          visit(child, currentFrame, nextShadowPath);
        }
      }

      if (tag === "iframe" || tag === "frame") {
        let frameUrl = "";
        try {
          frameUrl = el.src || attr(el, "src") || "";
        } catch (error) {}
        try {
          const childDoc = el.contentDocument;
          if (childDoc && childDoc.documentElement) {
            let resolvedUrl = frameUrl;
            try {
              resolvedUrl =
                (childDoc.location && childDoc.location.href) ||
                (el.contentWindow && el.contentWindow.location && el.contentWindow.location.href) ||
                frameUrl ||
                "about:blank";
            } catch (error) {}
            walkDocument(childDoc, resolvedUrl);
          } else {
            gaps.push({
              frame: frameUrl || null,
              reason: "cross_origin_or_inaccessible",
              selector: selectorFor(el),
            });
          }
        } catch (error) {
          gaps.push({
            frame: frameUrl || null,
            reason: (error && error.name) || "inaccessible",
            selector: selectorFor(el),
          });
        }
      }

      for (const child of Array.from(el.children || [])) {
        visit(child, currentFrame, shadowPath);
      }
    };

    const root = doc.documentElement;
    if (!root) return;
    for (const child of Array.from(root.children || [])) {
      visit(child, frameLabel, []);
    }
  };

  walkDocument(document, "top");
  return {
    url: location.href,
    title: document.title,
    controls,
    loaded_js_chunks: Array.from(scripts),
    document_id: String(performance.timeOrigin),
    document_urls: Array.from(documentUrls),
    frame_gaps: gaps,
    snapshot_html:
      includeSnapshot && document.documentElement ? document.documentElement.outerHTML : null,
  };
}"""


def select_page(browser: Any, url_match: str | None = None) -> Any:
    pages: list[Any] = []
    for context in list(getattr(browser, "contexts", []) or []):
        for page in list(getattr(context, "pages", []) or []):
            is_closed = getattr(page, "is_closed", None)
            if callable(is_closed):
                try:
                    if is_closed():
                        continue
                except Exception:
                    pass
            pages.append(page)
    if not pages:
        raise ValueError("CDP browser has no open pages")
    if not url_match:
        return pages[0]
    target = str(url_match)
    for page in pages:
        if str(getattr(page, "url", "") or "") == target:
            return page
    for page in pages:
        if str(getattr(page, "url", "") or "").startswith(target):
            return page
    available = [str(getattr(page, "url", "") or "") for page in pages]
    raise ValueError(f"no CDP page matches {target!r}; available: {available}")


def _attach(cdp_url: str) -> Any:
    """Attach with BBH's own driver; pages can detect stock Playwright."""
    if str(_BROWSER_SCRIPTS) not in sys.path:
        sys.path.insert(0, str(_BROWSER_SCRIPTS))
    from browser_provisioner import attach

    return attach(cdp_url)


def running_script_urls(page: Any, document_urls: Iterable[str] = ()) -> list[str]:
    """Return the URL of every external script loaded in the page's V8 context.

    The DOM and resource timing both lose chunks on a chunked app: webpack
    removes each ``<script>`` tag after it loads, and Chrome stops recording
    resource timing at 250 entries. V8 replays every script it holds when the
    debugger is enabled, so late, lazy chunks are included.
    """
    documents = {str(url).split("#", 1)[0] for url in document_urls}
    urls: dict[str, None] = {}

    def on_script(event: Mapping[str, Any]) -> None:
        # embedderName is the fetched URL even when a sourceURL comment renames the script.
        url = str(event.get("embedderName") or "").split("#", 1)[0]
        is_page_world = (event.get("executionContextAuxData") or {}).get("isDefault", True)
        is_inline = bool(event.get("startLine") or event.get("startColumn")) or url in documents
        if url.startswith(("http://", "https://")) and is_page_world and not is_inline:
            urls[url] = None

    session = page.context.new_cdp_session(page)
    try:
        session.on("Debugger.scriptParsed", on_script)
        session.send("Debugger.setSkipAllPauses", {"skip": True})  # a `debugger;` must not freeze the tab
        session.send("Debugger.enable")
        session.send("Debugger.disable")
    finally:
        session.detach()
    return list(urls)


def capture_from_cdp(
    cdp_url: str,
    *,
    url_match: str | None = None,
    include_snapshot: bool = False,
) -> dict[str, Any]:
    try:
        # Leaving the block only disconnects; the browser keeps running.
        with _attach(cdp_url) as browser:
            page = select_page(browser, url_match)
            payload = page.evaluate(CAPTURE_JS, {"include_snapshot": bool(include_snapshot)})
            if not isinstance(payload, dict):
                raise ValueError("browser capture returned a non-object payload")
            document_urls = payload.pop("document_urls", None) or []
            chunks = payload.get("loaded_js_chunks") or []
            try:
                running = running_script_urls(page, document_urls)
            except Exception as error:
                payload["capture_gaps"] = [{
                    "kind": "js-chunks",
                    "reason": f"script list came from the DOM only and may miss lazy chunks ({type(error).__name__})",
                }]
            else:
                payload["loaded_js_chunks"] = list(dict.fromkeys([*chunks, *running]))
    except (ValueError, OSError):
        raise
    except Exception as error:
        # Driver errors quote the control URL, which is a secret.
        detail = (str(error).splitlines() or [type(error).__name__])[0].replace(cdp_url.rstrip("/"), "<cdp-url>")
        raise ValueError(f"browser capture failed: {detail}") from None
    return payload


def load_payload_file(path: Path) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("payload file must contain a JSON object")
    return payload


def _clean_optional_string(value: Any, field: str, *, collapse: bool = False) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string or null")
    text = " ".join(value.split()) if collapse else value.strip()
    return text or None


def _derive_control_kind(tag: str, role: str | None, raw: Mapping[str, Any]) -> str:
    if tag == "input":
        return "input"
    if tag in {"textarea", "select", "button", "summary", "canvas"}:
        return tag
    if tag in {"a", "link"}:
        return "link"
    if tag == "contenteditable":
        return "contenteditable"
    if raw.get("contenteditable") is True or raw.get("is_contenteditable") is True:
        return "contenteditable"
    if role and role in ARIA_WIDGET_ROLES:
        return "aria_widget"
    raise ValueError(f"cannot classify DOM control tag={tag!r} role={role!r}")


def _normalize_raw_control(
    raw: Any,
    index: int,
    *,
    surface_node: Mapping[str, Any],
    default_source_need_id: str | None,
    seen_ids: Counter[str],
) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError(f"controls[{index}] must be an object")
    raw_tag = raw.get("tag")
    if not isinstance(raw_tag, str) or not raw_tag.strip():
        raise ValueError(f"controls[{index}] requires a non-empty tag")
    tag = raw_tag.strip().lower()
    raw_input_type = raw.get("input_type")
    if raw_input_type is None or (isinstance(raw_input_type, str) and not raw_input_type.strip()):
        raw_input_type = raw.get("type")
    if raw_input_type is None:
        input_type = None
    elif isinstance(raw_input_type, str):
        input_type = raw_input_type.strip().lower() or None
    else:
        raise ValueError(f"controls[{index}] input type must be a string or null")
    raw_role = raw.get("role")
    if raw_role is None or (isinstance(raw_role, str) and not raw_role.strip()):
        role = None
    elif isinstance(raw_role, str):
        role = raw_role.strip().split()[0].lower()
    else:
        raise ValueError(f"controls[{index}] role must be a string or null")
    raw_kind = raw.get("kind")
    if raw_kind is not None:
        if not isinstance(raw_kind, str) or raw_kind.strip() not in DOM_CONTROL_KINDS:
            raise ValueError(f"controls[{index}] has invalid kind: {raw_kind!r}")
        kind = raw_kind.strip()
    else:
        kind = _derive_control_kind(tag, role, raw)
    name = _clean_optional_string(raw.get("name"), f"controls[{index}].name")
    dom_id_source = raw.get("dom_id")
    if dom_id_source is None:
        dom_id_source = raw.get("id")
    dom_id = _clean_optional_string(dom_id_source, f"controls[{index}].id")
    testid_source = raw.get("data_testid")
    if testid_source is None:
        testid_source = raw.get("data-testid")
    data_testid = _clean_optional_string(testid_source, f"controls[{index}].data_testid")
    label = _clean_optional_string(
        raw.get("label"), f"controls[{index}].label", collapse=True
    )
    placeholder = _clean_optional_string(
        raw.get("placeholder"), f"controls[{index}].placeholder", collapse=True
    )
    selector = _clean_optional_string(raw.get("selector"), f"controls[{index}].selector")
    frame = _clean_optional_string(raw.get("frame"), f"controls[{index}].frame") or "top"
    shadow_path_raw = raw.get("shadow_path")
    if shadow_path_raw is None:
        shadow_path: list[str] = []
    elif not isinstance(shadow_path_raw, list) or not all(
        isinstance(part, str) for part in shadow_path_raw
    ):
        raise ValueError(f"controls[{index}].shadow_path must be a list of strings")
    else:
        shadow_path = [part for part in shadow_path_raw if part]
    raw_visible = raw.get("visible", True)
    if not isinstance(raw_visible, bool):
        raise ValueError(f"controls[{index}].visible must be a boolean")
    raw_ordinal = raw.get("ordinal")
    if raw_ordinal is None:
        raw_ordinal = index
    if isinstance(raw_ordinal, bool):
        raise ValueError(f"controls[{index}].ordinal must be a non-negative integer")
    try:
        ordinal = int(raw_ordinal)
    except (TypeError, ValueError) as error:
        raise ValueError(f"controls[{index}].ordinal must be a non-negative integer") from error
    if ordinal < 0:
        raise ValueError(f"controls[{index}].ordinal must be a non-negative integer")
    merged_constraints: dict[str, Any] = {}
    for key in DOM_CONTROL_CONSTRAINT_DEFAULTS:
        if key in raw:
            merged_constraints[key] = raw[key]
    raw_constraints = raw.get("constraints")
    if raw_constraints is not None:
        if not isinstance(raw_constraints, Mapping):
            raise ValueError(f"controls[{index}].constraints must be an object")
        merged_constraints.update(raw_constraints)
    constraints = normalize_constraints(merged_constraints)
    observed_at_raw = raw.get("observed_at")
    if observed_at_raw is None:
        observed_at = str(surface_node["observed_at"])
    elif isinstance(observed_at_raw, str) and observed_at_raw.strip():
        observed_at = observed_at_raw.strip()
    else:
        raise ValueError(f"controls[{index}].observed_at must be a string")
    observed_by = dict(surface_node.get("observed_by") or {})
    raw_observed_by = raw.get("observed_by")
    if raw_observed_by is not None:
        if not isinstance(raw_observed_by, Mapping):
            raise ValueError(f"controls[{index}].observed_by must be an object")
        observed_by.update(raw_observed_by)
    source_need = raw.get("source_need_id")
    if source_need is not None and not isinstance(source_need, str):
        raise ValueError(f"controls[{index}].source_need_id must be a string or null")
    source_need_id = (source_need.strip() or default_source_need_id) if isinstance(source_need, str) else default_source_need_id
    node_id = str(surface_node["id"])
    control_id = next_dom_control_id(
        seen_ids,
        node_id,
        tag=tag,
        input_type=input_type,
        role=role,
        name=name,
        dom_id=dom_id,
        data_testid=data_testid,
        selector=selector,
        frame=frame,
        shadow_path=shadow_path,
    )
    return {
        "schema": DOM_CONTROL_SCHEMA,
        "type": "dom-control",
        "id": control_id,
        "surface_node_id": node_id,
        "kind": kind,
        "tag": tag,
        "input_type": input_type,
        "role": role,
        "name": name,
        "dom_id": dom_id,
        "data_testid": data_testid,
        "label": label,
        "placeholder": placeholder,
        "selector": selector,
        "frame": frame,
        "shadow_path": shadow_path,
        "visible": raw_visible,
        "ordinal": ordinal,
        "constraints": constraints,
        "observed_at": observed_at,
        "observed_by": observed_by,
        "source_need_id": source_need_id,
    }


def normalize_capture(
    payload: Mapping[str, Any],
    *,
    kind: str = "route-root",
    name: str | None = None,
    parent_id: str | None = None,
    state_key: str | None = None,
    triggers: Iterable[str] | None = None,
    auth_state: str | None = None,
    role: str | None = None,
    build: str | None = None,
    source_need_id: str | None = None,
    agent_id: str | None = None,
    run_id: str | None = None,
    method: str = "GET",
    snapshot_path: str | None = None,
    url_fallback: str | None = None,
) -> dict[str, Any]:
    if not isinstance(payload, Mapping):
        raise ValueError("capture payload must be an object")
    raw_url = payload.get("url") or url_fallback
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("capture payload requires a non-empty url")
    url = raw_url.strip()
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"capture url must be absolute: {url}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"capture url has no hostname: {url}")
    path = parsed.path or "/"
    if kind not in SURFACE_NODE_KINDS:
        raise ValueError(f"invalid surface-node kind: {kind}")
    node_method = normalize_method(method)
    raw_title = payload.get("title")
    if raw_title is not None and not isinstance(raw_title, str):
        raise ValueError("capture payload title must be a string")
    title = (raw_title or "").strip() or None
    if name is not None and not isinstance(name, str):
        raise ValueError("name must be a string or null")
    if state_key is not None and not isinstance(state_key, str):
        raise ValueError("state_key must be a string or null")
    if state_key is not None and state_key.strip():
        normalized_state_key = state_key.strip()
    elif kind == "route-root":
        normalized_state_key = "root"
    else:
        seed = (name or title or "subsurface").strip()
        normalized_state_key = slug(seed)
    node_name = (name or title or "").strip() or normalized_state_key
    raw_auth = auth_state if auth_state is not None else payload.get("auth_state")
    if raw_auth is None or (isinstance(raw_auth, str) and not raw_auth.strip()):
        node_auth = "unknown"
    elif isinstance(raw_auth, str):
        node_auth = raw_auth.strip()
    else:
        raise ValueError("auth_state must be a string or null")
    observed_at_raw = payload.get("observed_at")
    if observed_at_raw is None:
        observed_at = utc_now()
    elif isinstance(observed_at_raw, str) and observed_at_raw.strip():
        observed_at = observed_at_raw.strip()
    else:
        raise ValueError("capture observed_at must be a non-empty string or null")
    observed_by_raw = payload.get("observed_by")
    if observed_by_raw is None:
        observed_by: dict[str, Any] = {}
    elif isinstance(observed_by_raw, Mapping):
        observed_by = dict(observed_by_raw)
    else:
        raise ValueError("capture observed_by must be an object")
    if agent_id is not None:
        observed_by["agent_id"] = agent_id
    if run_id is not None:
        observed_by["run_id"] = run_id
    observed_by.setdefault("agent_id", None)
    observed_by.setdefault("run_id", None)
    trigger_values: list[str] = []
    if triggers is not None:
        if isinstance(triggers, str):
            raise ValueError("triggers must be a list of strings")
        for value in triggers:
            if not isinstance(value, str) or not value.strip():
                raise ValueError("triggers must contain non-empty strings")
            trigger_values.append(value.strip())
    raw_chunks = payload.get("loaded_js_chunks", [])
    if raw_chunks is None:
        raw_chunks = []
    if not isinstance(raw_chunks, list):
        raise ValueError("loaded_js_chunks must be a list of strings")
    chunks: list[str] = []
    seen_chunks: set[str] = set()
    for chunk in raw_chunks:
        if not isinstance(chunk, str):
            raise ValueError("loaded_js_chunks must be a list of strings")
        value = chunk.strip()
        if value and value not in seen_chunks:
            seen_chunks.add(value)
            chunks.append(value)
    raw_gaps = payload.get("frame_gaps", [])
    if raw_gaps is None:
        raw_gaps = []
    if not isinstance(raw_gaps, list):
        raise ValueError("frame_gaps must be a list")
    raw_controls = payload.get("controls", [])
    if raw_controls is None:
        raw_controls = []
    if not isinstance(raw_controls, list):
        raise ValueError("controls must be a list of objects")
    if parent_id is not None and not isinstance(parent_id, str):
        raise ValueError("parent_id must be a string or null")
    parent = parent_id.strip() if isinstance(parent_id, str) and parent_id.strip() else None
    role_value = _clean_optional_string(role if role is not None else payload.get("role"), "role")
    build_value = _clean_optional_string(build if build is not None else payload.get("build"), "build")
    source_need_value = _clean_optional_string(
        source_need_id if source_need_id is not None else payload.get("source_need_id"),
        "source_need_id",
    )
    evidence_raw = payload.get("evidence", [])
    if evidence_raw is None:
        evidence_raw = []
    if not isinstance(evidence_raw, list):
        raise ValueError("evidence must be a list")
    notes_raw = payload.get("notes")
    if notes_raw is not None and not isinstance(notes_raw, str):
        raise ValueError("notes must be a string or null")
    node_id = surface_node_id(host, path, normalized_state_key, node_auth)
    node = {
        "schema": SURFACE_NODE_SCHEMA,
        "type": "surface-node",
        "id": node_id,
        "parent_id": parent,
        "kind": kind,
        "name": node_name,
        "state_key": normalized_state_key,
        "state_path": [path, normalized_state_key],
        "url": url,
        "host": host,
        "path": path,
        "path_key": normalize_path(path),
        "method": node_method,
        "route_id": None,
        "route_identity": route_identity(node_method, url),
        "trigger": trigger_values,
        "auth_state": node_auth,
        "role": role_value,
        "build": build_value,
        "observed_at": observed_at,
        "observed_by": observed_by,
        "source_need_id": source_need_value,
        "document_id": _clean_optional_string(payload.get("document_id"), "document_id"),
        "loaded_js_chunks": chunks,
        "frame_gaps": list(raw_gaps),
        "snapshot_path": snapshot_path,
        "evidence": list(evidence_raw),
        "notes": notes_raw.strip() if isinstance(notes_raw, str) and notes_raw.strip() else None,
    }
    seen_ids: Counter[str] = Counter()
    controls = [
        _normalize_raw_control(
            raw_control,
            index,
            surface_node=node,
            default_source_need_id=source_need_value,
            seen_ids=seen_ids,
        )
        for index, raw_control in enumerate(raw_controls)
    ]
    return {"surface_node": node, "controls": controls}


def _read_cdp_url(args: argparse.Namespace) -> str:
    if args.cdp_url:
        value = str(args.cdp_url).strip()
    elif args.cdp_url_file:
        value = Path(args.cdp_url_file).read_text(encoding="utf-8").strip()
    else:
        raise ValueError("capture requires --payload-file, --cdp-url, or --cdp-url-file")
    if not value:
        raise ValueError("CDP URL is empty")
    return value


def run_capture(args: argparse.Namespace) -> dict[str, Any]:
    source = "browser"
    if args.payload_file:
        if args.cdp_url or args.cdp_url_file:
            raise ValueError("--payload-file cannot be combined with --cdp-url/--cdp-url-file")
        payload = load_payload_file(Path(args.payload_file))
        payload_source = payload.get("source")
        if payload_source is not None:
            if not isinstance(payload_source, str) or not payload_source.strip():
                raise ValueError("payload source must be a non-empty string")
            source = payload_source.strip()
    else:
        cdp_url = _read_cdp_url(args)
        payload = capture_from_cdp(
            cdp_url,
            url_match=args.url,
            include_snapshot=bool(args.snapshot_out),
        )
    snapshot_gaps: list[dict[str, Any]] = []
    snapshot_written = False
    snapshot_path_value: str | None = None
    snapshot_html = payload.get("snapshot_html")
    if args.snapshot_out:
        if isinstance(snapshot_html, str) and snapshot_html:
            snapshot_target = Path(args.snapshot_out)
            snapshot_target.parent.mkdir(parents=True, exist_ok=True)
            snapshot_target.write_text(snapshot_html, encoding="utf-8")
            snapshot_path_value = str(snapshot_target)
            snapshot_written = True
        else:
            snapshot_gaps.append(
                {
                    "kind": "snapshot",
                    "reason": "snapshot_html was not present in the capture payload",
                }
            )
    normalized = normalize_capture(
        payload,
        kind=args.kind,
        name=args.name,
        parent_id=args.parent_id,
        state_key=args.state_key,
        triggers=args.trigger,
        auth_state=args.auth_state,
        role=args.role,
        build=args.build,
        source_need_id=args.source_need_id,
        agent_id=args.agent_id,
        run_id=args.run_id,
        method=args.method,
        snapshot_path=snapshot_path_value,
        url_fallback=args.url,
    )
    result = write_surface_bundle(
        args.program,
        normalized["surface_node"],
        normalized["controls"],
        source=source,
        shared_base=args.shared_base,
        run_id=args.run_id,
    )
    node = result["surface_node"]
    controls = result["controls"]
    receipt = {
        "program": args.program,
        "root": result["root"],
        "surface_node": node,
        "surface_node_id": node["id"],
        "controls": controls,
        "dom_control_ids": [control["id"] for control in controls],
        "route_id": result["route_id"],
        "route_created": result["route_created"],
        "counts": result["counts"],
        "snapshot": {
            "path": node.get("snapshot_path"),
            "written": snapshot_written,
            "gaps": snapshot_gaps,
        },
        # Everything this capture could not read, frames included.
        "gaps": snapshot_gaps + list(payload.get("capture_gaps") or []) + [
            {"kind": "frame", **gap} if isinstance(gap, dict) else {"kind": "frame", "reason": str(gap)}
            for gap in node["frame_gaps"]
        ],
    }
    if node["frame_gaps"]:
        print(f"{len(node['frame_gaps'])} frame(s) could not be read; their controls are not in this capture",
              file=sys.stderr)
    return receipt


def summarize_receipt(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Shorten a receipt for an agent: a large app has hundreds of controls and chunks."""
    node = receipt["surface_node"]
    controls = sorted(
        receipt["controls"],
        key=lambda control: not control_takes_value(control["kind"], control["input_type"], control["role"]),
    )
    new_chunks = node.get("new_js_chunks")
    short = {key: receipt[key] for key in (
        "program", "root", "surface_node_id", "route_id", "route_created", "counts", "snapshot", "gaps",
    )}
    short.update({
        "url": node["url"],
        "state_key": node["state_key"],
        "parent_id": node["parent_id"],
        "frame_gaps": len(node["frame_gaps"]),
        "control_kinds": dict(Counter(control["kind"] for control in controls)),
        "controls": [
            {
                "id": control["id"],
                "kind": control["kind"],
                "name": control["name"] or control["label"] or control["placeholder"] or control["selector"],
            }
            for control in controls[:RECEIPT_ROW_LIMIT]
        ],
        "controls_omitted": max(0, len(controls) - RECEIPT_ROW_LIMIT),
        "loaded_js_chunk_count": len(node["loaded_js_chunks"]),
        "chunk_baseline": node.get("chunk_baseline"),
        "new_js_chunk_count": None if new_chunks is None else len(new_chunks),
        "new_js_chunks": None if new_chunks is None else new_chunks[:RECEIPT_ROW_LIMIT],
    })
    return short


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Capture DOM surface nodes and controls into live-map.")
    sub = parser.add_subparsers(dest="command", required=True)
    capture = sub.add_parser("capture", help="Capture one page state into live-map")
    capture.add_argument("--program", required=True)
    capture.add_argument("--payload-file", type=Path, help="Pre-captured JSON payload instead of a live CDP tab")
    capture.add_argument("--cdp-url", help="Chrome DevTools Protocol endpoint URL")
    capture.add_argument("--cdp-url-file", type=Path, help="File containing the CDP endpoint URL")
    capture.add_argument("--url", help="Exact or prefix tab URL to select (payload-file: fallback page URL)")
    capture.add_argument("--name")
    capture.add_argument("--kind", choices=sorted(SURFACE_NODE_KINDS), default="route-root")
    capture.add_argument("--parent-id")
    capture.add_argument("--state-key")
    capture.add_argument("--trigger", action="append", default=[])
    capture.add_argument("--auth-state")
    capture.add_argument("--role")
    capture.add_argument("--build")
    capture.add_argument("--source-need-id")
    capture.add_argument("--agent-id")
    capture.add_argument("--run-id")
    capture.add_argument("--method", default="GET")
    capture.add_argument("--snapshot-out", type=Path)
    capture.add_argument("--shared-base", help="Override HARNESS_SHARED_BASE")
    capture.add_argument("--full", action="store_true", help="Print every stored control and chunk, not a summary")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        receipt = run_capture(args)
    except (ValueError, OSError, json.JSONDecodeError) as error:
        parser.error(str(error))
    print(json.dumps(receipt if args.full else summarize_receipt(receipt), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
