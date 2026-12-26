/**
 * The only place the portal makes DOM nodes.
 *
 * Everything is built with createElement, createTextNode and textContent.
 * There is no HTML parsing anywhere (the page's Content-Security-Policy
 * forbids it too, with Trusted Types), no link is ever made (the tag list
 * below has no "a"), and attribute names are the fixed ones written out in
 * `h`. So text from the API, whatever it holds, can only ever become text.
 */
import { ModelWritten, Untrusted, type Phrase } from "./decode.ts";
import { S } from "./strings.ts";
import { when } from "./time.ts";

type Tag =
  | "div" | "p" | "span" | "h1" | "h2" | "h3" | "ul" | "ol" | "li" | "dl" | "dt" | "dd"
  | "table" | "caption" | "thead" | "tbody" | "tr" | "th" | "td"
  | "button" | "form" | "label" | "input" | "textarea" | "select" | "option" | "fieldset" | "legend"
  | "section" | "article" | "header" | "footer" | "nav" | "main" | "dialog" | "details" | "summary"
  | "bdi" | "strong" | "em" | "time" | "pre";

export type Child = Node | string | Untrusted | ModelWritten | null | undefined | false | Child[];

export interface Props {
  class?: string;
  id?: string;
  for?: string;
  type?: "button" | "submit" | "text" | "password" | "checkbox";
  role?: "alert" | "status" | "group" | "list";
  scope?: "col" | "row";
  ariaLabel?: string;
  ariaLabelledby?: string;
  ariaDescribedby?: string;
  ariaLive?: "polite" | "assertive";
  ariaBusy?: boolean;
  /** A button that must keep the focus while it does nothing (a disabled one would lose it). */
  ariaDisabled?: boolean;
  ariaCurrent?: "page";
  ariaHidden?: boolean;
  tabIndex?: number;
  value?: string;
  maxLength?: number;
  rows?: number;
  disabled?: boolean;
  required?: boolean;
  checked?: boolean;
  autocomplete?: "off";
  spellcheck?: boolean;
  method?: "post" | "dialog";
  /** Marks a region that shows data from the API; the tests look inside these. */
  region?: "data";
  testid?: string;
  /**
   * What this row or card is about, as an id: after a list is drawn again,
   * the focus and the opened details go back to the row with the same key.
   */
  key?: string;
  /** A table cell's column name, shown before the cell when the table is stacked on a narrow screen. Fixed words only. */
  label?: string;
  onClick?: (e: MouseEvent) => void;
  onSubmit?: (e: SubmitEvent) => void;
  onInput?: (e: Event) => void;
  onChange?: (e: Event) => void;
}

/** Longer text than this is cut, with a note of how much was left out. */
export const CLAMP_INLINE = 400;
export const CLAMP_BLOCK = 8000;

export function clamp(text: string, max: number): string {
  const chars = [...text];
  return chars.length <= max ? text : chars.slice(0, max).join("") + S.clamped(chars.length - max);
}

function append(parent: Node, child: Child): void {
  if (child === null || child === undefined || child === false) return;
  if (Array.isArray(child)) {
    for (const c of child) append(parent, c);
  } else if (typeof child === "string") {
    parent.appendChild(document.createTextNode(child));
  } else if (child instanceof Untrusted) {
    parent.appendChild(untrustedText(child));
  } else if (child instanceof ModelWritten) {
    parent.appendChild(modelText(child));
  } else {
    parent.appendChild(child);
  }
}

export function h<K extends Tag>(tag: K, props: Props = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (props.class !== undefined) el.className = props.class;
  if (props.id !== undefined) el.id = props.id;
  if (props.for !== undefined) el.setAttribute("for", props.for);
  if (props.type !== undefined) el.setAttribute("type", props.type);
  if (props.role !== undefined) el.setAttribute("role", props.role);
  if (props.scope !== undefined) el.setAttribute("scope", props.scope);
  if (props.ariaLabel !== undefined) el.setAttribute("aria-label", props.ariaLabel);
  if (props.ariaLabelledby !== undefined) el.setAttribute("aria-labelledby", props.ariaLabelledby);
  if (props.ariaDescribedby !== undefined) el.setAttribute("aria-describedby", props.ariaDescribedby);
  if (props.ariaLive !== undefined) el.setAttribute("aria-live", props.ariaLive);
  if (props.ariaBusy !== undefined) el.setAttribute("aria-busy", props.ariaBusy ? "true" : "false");
  if (props.ariaCurrent !== undefined) el.setAttribute("aria-current", props.ariaCurrent);
  if (props.ariaHidden !== undefined) el.setAttribute("aria-hidden", props.ariaHidden ? "true" : "false");
  if (props.tabIndex !== undefined) el.tabIndex = props.tabIndex;
  if (props.maxLength !== undefined) el.setAttribute("maxlength", String(props.maxLength));
  if (props.rows !== undefined) el.setAttribute("rows", String(props.rows));
  if (props.disabled) el.setAttribute("disabled", "");
  if (props.required) el.setAttribute("required", "");
  if (props.autocomplete !== undefined) el.setAttribute("autocomplete", props.autocomplete);
  if (props.spellcheck !== undefined) el.setAttribute("spellcheck", props.spellcheck ? "true" : "false");
  if (props.method !== undefined) el.setAttribute("method", props.method);
  if (props.region !== undefined) el.setAttribute("data-region", props.region);
  if (props.testid !== undefined) el.setAttribute("data-testid", props.testid);
  if (props.key !== undefined) el.setAttribute("data-key", props.key);
  if (props.label !== undefined) el.setAttribute("data-label", props.label);
  if (props.ariaDisabled !== undefined) el.setAttribute("aria-disabled", props.ariaDisabled ? "true" : "false");
  for (const c of children) append(el, c);
  // After the children: a select's value needs its options.
  if (props.value !== undefined) (el as unknown as { value: string }).value = props.value;
  if (props.checked !== undefined) (el as unknown as { checked: boolean }).checked = props.checked;
  if (props.onClick) el.addEventListener("click", props.onClick as EventListener);
  if (props.onSubmit) el.addEventListener("submit", props.onSubmit as EventListener);
  if (props.onInput) el.addEventListener("input", props.onInput);
  if (props.onChange) el.addEventListener("change", props.onChange);
  return el;
}

/**
 * One line: every run of white space, line breaks, tabs, control characters
 * and Unicode line separators becomes one space. A name is one line, so a
 * name with line breaks in it cannot draw extra rows inside a card.
 */
export function oneLine(text: string): string {
  return text.replace(/[\s\u0000-\u001f\u007f-\u009f\u2028\u2029]+/gu, " ").trim();
}

/**
 * Text a device, a directory or a person wrote: plain text in a <bdi>, cut
 * when very long. Inline text (a name, an id, a parameter, a reported
 * value) is made one line. `block` is for the body of a message, the one
 * place where the writer's own line breaks are kept.
 */
export function untrustedText(u: Untrusted, max: number = CLAMP_INLINE, block = false): HTMLElement {
  const el = document.createElement("bdi");
  el.className = block ? "untrusted block" : "untrusted";
  el.textContent = clamp(block ? u.text : oneLine(u.text), max);
  return el;
}

/** What a model wrote is prose: its line breaks are kept. It is only ever shown inside the labelled block. */
function modelText(m: ModelWritten): HTMLElement {
  const el = document.createElement("bdi");
  el.className = "untrusted block model-text";
  el.textContent = clamp(m.text, CLAMP_BLOCK);
  return el;
}

/**
 * A time as the portal says it ("today 14:05, 2 hours ago"), in an element
 * that remembers the time itself, so that "2 hours ago" can be brought up
 * to date without drawing the list again (refreshTimes).
 */
export function timeText(d: Date | null): HTMLElement | string {
  if (d === null) return S.unknownTime;
  const el = document.createElement("time");
  el.setAttribute("datetime", d.toISOString());
  el.textContent = when(d);
  return el;
}

/** Brings every time inside `root` up to date. */
export function refreshTimes(root: Element): void {
  root.querySelectorAll("time[datetime]").forEach((el) => {
    const d = new Date(el.getAttribute("datetime") ?? "");
    if (!Number.isNaN(d.getTime())) el.textContent = when(d);
  });
}

/** A bordered block for what a model wrote, with the label first. Everything model-written is shown inside one. */
export function aiBlock(...children: Child[]): HTMLElement {
  return h("div", { class: "ai-block", testid: "ai-block" }, h("p", { class: "ai-label" }, S.aiLabel), ...children);
}

/** The words for a fixed value, or "Not recognised" with the raw value as plain text. */
export function phraseText(p: Phrase): Child {
  if (p.known) return p.text;
  return p.raw.text === "" ? S.notRecognised : [S.notRecognised, " (", untrustedText(p.raw, 80), ")"];
}

export function clear(el: Element): void {
  el.textContent = "";
}

export function replace(el: Element, ...children: Child[]): void {
  clear(el);
  for (const c of children) append(el, c);
}

/** Name and value pairs as a description list. */
export function dl(rows: [Child, Child][], cls = "facts"): HTMLElement {
  return h("dl", { class: cls }, ...rows.map(([k, v]) => h("div", { class: "fact" }, h("dt", {}, k), h("dd", {}, v))));
}

let ids = 0;
/** A fresh element id, for tying a label to its field. */
export function newId(prefix: string): string {
  ids += 1;
  return `${prefix}-${ids}`;
}
