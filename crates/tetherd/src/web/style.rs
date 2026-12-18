//! The web console's look (Material 3, Baseline purple scheme, light and
//! dark), written as Rust data and rendered to the stylesheet that
//! `/static/console.css` serves.

use std::sync::OnceLock;

/// A selector and its declarations (property, value).
type Decls = &'static [(&'static str, &'static str)];

enum Item {
    Rule(&'static str, Decls),
    /// An at-rule (a media query) and the rules inside it.
    Media(&'static str, &'static [Item]),
}
use Item::{Media, Rule};

/// The stylesheet, built once.
pub fn css() -> &'static str {
    static CSS: OnceLock<String> = OnceLock::new();
    CSS.get_or_init(|| {
        let mut out = String::with_capacity(24 << 10);
        render(SHEET, "", &mut out);
        out
    })
}

fn render(items: &[Item], indent: &str, out: &mut String) {
    for item in items {
        match item {
            Rule(sel, decls) => {
                out.push_str(indent);
                out.push_str(sel);
                out.push_str(" {\n");
                for (k, v) in *decls {
                    out.push_str(indent);
                    out.push_str("  ");
                    out.push_str(k);
                    out.push_str(": ");
                    out.push_str(v);
                    out.push_str(";\n");
                }
                out.push_str(indent);
                out.push_str("}\n");
            }
            Media(query, inner) => {
                out.push_str(query);
                out.push_str(" {\n");
                render(inner, "  ", out);
                out.push_str("}\n");
            }
        }
    }
}

const SHEET: &[Item] = &[
    // Tether web console. Material 3, Baseline (purple) scheme, light and dark.
    Rule(
        ":root",
        &[
            ("color-scheme", "light dark"),
            ("--primary", "#6750a4"),
            ("--on-primary", "#ffffff"),
            ("--primary-container", "#eaddff"),
            ("--on-primary-container", "#21005d"),
            ("--secondary-container", "#e8def8"),
            ("--on-secondary-container", "#1d192b"),
            ("--tertiary-container", "#ffd8e4"),
            ("--on-tertiary-container", "#31111d"),
            ("--error", "#b3261e"),
            ("--on-error", "#ffffff"),
            ("--error-container", "#f9dedc"),
            ("--on-error-container", "#410e0b"),
            ("--success", "#146c2e"),
            ("--success-container", "#c4eed0"),
            ("--on-success-container", "#072711"),
            ("--surface", "#fef7ff"),
            ("--surface-dim", "#ded8e1"),
            ("--surface-container-lowest", "#ffffff"),
            ("--surface-container-low", "#f7f2fa"),
            ("--surface-container", "#f3edf7"),
            ("--surface-container-high", "#ece6f0"),
            ("--surface-container-highest", "#e6e0e9"),
            ("--on-surface", "#1d1b20"),
            ("--on-surface-variant", "#49454f"),
            ("--outline", "#79747e"),
            ("--outline-variant", "#cac4d0"),
            ("--scrim", "rgba(0, 0, 0, .32)"),
            ("--state-hover", "rgba(29, 27, 32, .08)"),
            ("--state-press", "rgba(29, 27, 32, .12)"),
            ("--shadow-1", "0 1px 2px rgba(0, 0, 0, .3), 0 1px 3px 1px rgba(0, 0, 0, .15)"),
            ("--shadow-3", "0 4px 8px 3px rgba(0, 0, 0, .15), 0 1px 3px rgba(0, 0, 0, .3)"),
            ("--font", "Roboto, \"Segoe UI\", system-ui, -apple-system, \"Helvetica Neue\", Arial, sans-serif"),
            ("--mono", "\"Roboto Mono\", ui-monospace, \"SFMono-Regular\", Menlo, Consolas, \"DejaVu Sans Mono\", monospace"),
        ],
    ),
    Media("@media (prefers-color-scheme: dark)", &[
        Rule(
            ":root",
            &[
                ("--primary", "#d0bcff"),
                ("--on-primary", "#381e72"),
                ("--primary-container", "#4f378b"),
                ("--on-primary-container", "#eaddff"),
                ("--secondary-container", "#4a4458"),
                ("--on-secondary-container", "#e8def8"),
                ("--tertiary-container", "#633b48"),
                ("--on-tertiary-container", "#ffd8e4"),
                ("--error", "#f2b8b5"),
                ("--on-error", "#601410"),
                ("--error-container", "#8c1d18"),
                ("--on-error-container", "#f9dedc"),
                ("--success", "#a6d4b4"),
                ("--success-container", "#0f5223"),
                ("--on-success-container", "#c4eed0"),
                ("--surface", "#141218"),
                ("--surface-dim", "#141218"),
                ("--surface-container-lowest", "#0f0d13"),
                ("--surface-container-low", "#1d1b20"),
                ("--surface-container", "#211f26"),
                ("--surface-container-high", "#2b2930"),
                ("--surface-container-highest", "#36343b"),
                ("--on-surface", "#e6e0e9"),
                ("--on-surface-variant", "#cac4d0"),
                ("--outline", "#938f99"),
                ("--outline-variant", "#49454f"),
                ("--state-hover", "rgba(230, 224, 233, .08)"),
                ("--state-press", "rgba(230, 224, 233, .12)"),
            ],
        ),
    ]),
    Rule("*", &[("box-sizing", "border-box")]),
    Rule("html, body", &[("margin", "0"), ("height", "100%")]),
    Rule(
        "body",
        &[
            ("font", "400 14px/20px var(--font)"),
            ("letter-spacing", ".25px"),
            ("background", "var(--surface)"),
            ("color", "var(--on-surface)"),
            ("-webkit-font-smoothing", "antialiased"),
        ],
    ),
    Rule("a", &[("color", "var(--primary)"), ("text-decoration", "none")]),
    Rule("a:hover", &[("text-decoration", "underline")]),
    Rule("h1, h2, h3", &[("margin", "0"), ("font-weight", "400")]),
    Rule("code, .mono", &[("font-family", "var(--mono)"), ("font-size", "13px"), ("letter-spacing", "0")]),
    Rule(
        "svg.i",
        &[
            ("width", "24px"),
            ("height", "24px"),
            ("flex", "none"),
            ("fill", "currentColor"),
            ("vertical-align", "middle"),
        ],
    ),
    Rule("svg.i.s", &[("width", "18px"), ("height", "18px")]),
    Rule(".muted", &[("color", "var(--on-surface-variant)")]),
    Rule(".small", &[("font-size", "12px"), ("line-height", "16px"), ("letter-spacing", ".4px")]),
    Rule(".narrow", &[("max-width", "560px")]),
    Rule(".grow1", &[("flex", "1"), ("min-width", "200px")]),
    Rule(
        ".sr",
        &[
            ("position", "absolute"),
            ("width", "1px"),
            ("height", "1px"),
            ("overflow", "hidden"),
            ("clip", "rect(0 0 0 0)"),
        ],
    ),
    // --- app frame: navigation rail + content ------------------------------------
    Rule(
        ".app",
        &[
            ("display", "flex"),
            ("min-height", "100vh"),
            ("background", "linear-gradient(to right, var(--surface-container) 88px, var(--surface) 88px)"),
        ],
    ),
    Rule(
        ".rail",
        &[
            ("position", "sticky"),
            ("top", "0"),
            ("height", "100vh"),
            ("width", "88px"),
            ("flex", "none"),
            ("display", "flex"),
            ("flex-direction", "column"),
            ("align-items", "center"),
            ("padding", "20px 0 16px"),
            ("background", "var(--surface-container)"),
        ],
    ),
    Rule(
        ".rail .logo",
        &[
            ("width", "56px"),
            ("height", "56px"),
            ("margin-bottom", "28px"),
            ("display", "grid"),
            ("place-items", "center"),
            ("border-radius", "16px"),
            ("background", "var(--primary-container)"),
            ("color", "var(--on-primary-container)"),
        ],
    ),
    Rule(".rail nav", &[("display", "flex"), ("flex-direction", "column"), ("gap", "12px")]),
    Rule(
        ".rail .dest",
        &[
            ("display", "flex"),
            ("flex-direction", "column"),
            ("align-items", "center"),
            ("gap", "4px"),
            ("width", "80px"),
            ("color", "var(--on-surface-variant)"),
            ("text-decoration", "none"),
        ],
    ),
    Rule(
        ".rail .dest .pill",
        &[
            ("width", "56px"),
            ("height", "32px"),
            ("border-radius", "16px"),
            ("display", "grid"),
            ("place-items", "center"),
            ("transition", "background .15s"),
        ],
    ),
    Rule(".rail .dest:hover .pill", &[("background", "var(--state-hover)")]),
    Rule(
        ".rail .dest span.l",
        &[
            ("font-size", "12px"),
            ("font-weight", "500"),
            ("line-height", "16px"),
            ("letter-spacing", ".5px"),
            ("text-align", "center"),
        ],
    ),
    Rule(".rail .dest.on", &[("color", "var(--on-surface)")]),
    Rule(
        ".rail .dest.on .pill",
        &[
            ("background", "var(--secondary-container)"),
            ("color", "var(--on-secondary-container)"),
        ],
    ),
    Rule(".rail .dest.on span.l", &[("font-weight", "700")]),
    Rule(".rail .spacer", &[("flex", "1")]),
    Rule(".rail form", &[("margin", "0")]),
    Rule(".main", &[("flex", "1"), ("min-width", "0"), ("padding", "24px 32px 48px"), ("max-width", "1440px")]),
    Rule(
        ".top",
        &[
            ("display", "flex"),
            ("align-items", "center"),
            ("gap", "16px"),
            ("min-height", "48px"),
            ("margin-bottom", "20px"),
        ],
    ),
    Rule(".top h1", &[("font-size", "28px"), ("line-height", "36px")]),
    Rule(".top .grow", &[("flex", "1")]),
    Rule(
        ".top .who",
        &[
            ("display", "flex"),
            ("align-items", "center"),
            ("gap", "8px"),
            ("color", "var(--on-surface-variant)"),
        ],
    ),
    Rule(
        ".avatar",
        &[
            ("width", "32px"),
            ("height", "32px"),
            ("border-radius", "50%"),
            ("display", "grid"),
            ("place-items", "center"),
            ("flex", "none"),
            ("background", "var(--primary)"),
            ("color", "var(--on-primary)"),
            ("font-weight", "500"),
        ],
    ),
    Rule(
        ".crumb",
        &[
            ("display", "flex"),
            ("align-items", "center"),
            ("gap", "4px"),
            ("color", "var(--on-surface-variant)"),
        ],
    ),
    // --- cards, lists, tables ---------------------------------------------------
    Rule(
        ".card",
        &[
            ("background", "var(--surface-container-low)"),
            ("border-radius", "12px"),
            ("padding", "20px 24px"),
            ("margin-bottom", "16px"),
        ],
    ),
    Rule(".card.elevated", &[("background", "var(--surface-container-low)"), ("box-shadow", "var(--shadow-1)")]),
    Rule(".card.outlined", &[("background", "var(--surface)"), ("border", "1px solid var(--outline-variant)")]),
    Rule(".card h2", &[("font-size", "22px"), ("line-height", "28px"), ("margin-bottom", "4px")]),
    Rule(
        "h3.section",
        &[
            ("font-size", "16px"),
            ("line-height", "24px"),
            ("font-weight", "500"),
            ("letter-spacing", ".15px"),
            ("margin", "24px 0 8px"),
        ],
    ),
    Rule(
        ".card h3",
        &[
            ("font-size", "16px"),
            ("line-height", "24px"),
            ("font-weight", "500"),
            ("letter-spacing", ".15px"),
            ("margin-bottom", "8px"),
        ],
    ),
    Rule(".card p", &[("margin", "4px 0 12px")]),
    Rule(
        ".cards",
        &[
            ("display", "grid"),
            ("grid-template-columns", "repeat(auto-fill, minmax(340px, 1fr))"),
            ("gap", "16px"),
            ("align-items", "start"),
        ],
    ),
    Rule(".cards .card", &[("margin-bottom", "0")]),
    Rule(
        ".stats",
        &[
            ("display", "grid"),
            ("grid-template-columns", "repeat(auto-fill, minmax(160px, 1fr))"),
            ("gap", "12px"),
            ("margin-bottom", "16px"),
        ],
    ),
    Rule(
        ".stat",
        &[
            ("background", "var(--surface-container-low)"),
            ("border-radius", "12px"),
            ("padding", "14px 18px"),
        ],
    ),
    Rule(".stat b", &[("display", "block"), ("font-size", "28px"), ("line-height", "36px"), ("font-weight", "400")]),
    Rule(
        ".table-wrap",
        &[
            ("background", "var(--surface-container-low)"),
            ("border-radius", "12px"),
            ("overflow-x", "auto"),
        ],
    ),
    Rule("table", &[("width", "100%"), ("border-collapse", "collapse")]),
    Rule(
        "th, td",
        &[
            ("text-align", "left"),
            ("padding", "12px 16px"),
            ("vertical-align", "middle"),
            ("white-space", "nowrap"),
        ],
    ),
    Rule(
        "th",
        &[
            ("font-size", "12px"),
            ("line-height", "16px"),
            ("font-weight", "500"),
            ("letter-spacing", ".5px"),
            ("color", "var(--on-surface-variant)"),
            ("border-bottom", "1px solid var(--outline-variant)"),
        ],
    ),
    Rule("td", &[("border-bottom", "1px solid var(--outline-variant)")]),
    Rule("tr:last-child td", &[("border-bottom", "0")]),
    Rule("tbody tr:hover", &[("background", "var(--state-hover)")]),
    Rule("td.wrap", &[("white-space", "normal"), ("word-break", "break-word"), ("min-width", "200px")]),
    Rule("td.actions", &[("text-align", "right")]),
    Rule(
        "td .sub",
        &[
            ("display", "block"),
            ("font-size", "12px"),
            ("line-height", "16px"),
            ("color", "var(--on-surface-variant)"),
        ],
    ),
    Rule(".empty", &[("padding", "40px 16px"), ("text-align", "center"), ("color", "var(--on-surface-variant)")]),
    Rule(
        ".dot",
        &[
            ("display", "inline-block"),
            ("width", "10px"),
            ("height", "10px"),
            ("border-radius", "50%"),
            ("background", "var(--outline)"),
            ("vertical-align", "middle"),
            ("margin-right", "6px"),
        ],
    ),
    Rule(".dot.on", &[("background", "#2e9e4f"), ("box-shadow", "0 0 0 3px rgba(46, 158, 79, .2)")]),
    Rule(
        ".chip",
        &[
            ("display", "inline-flex"),
            ("align-items", "center"),
            ("gap", "4px"),
            ("height", "24px"),
            ("padding", "0 10px"),
            ("border-radius", "8px"),
            ("font-size", "12px"),
            ("font-weight", "500"),
            ("letter-spacing", ".5px"),
            ("background", "var(--surface-container-high)"),
            ("color", "var(--on-surface-variant)"),
        ],
    ),
    Rule(".chip.primary", &[("background", "var(--secondary-container)"), ("color", "var(--on-secondary-container)")]),
    Rule(".chip.err", &[("background", "var(--error-container)"), ("color", "var(--on-error-container)")]),
    Rule(".chip.ok", &[("background", "var(--success-container)"), ("color", "var(--on-success-container)")]),
    Rule(".chip.warn", &[("background", "var(--tertiary-container)"), ("color", "var(--on-tertiary-container)")]),
    Rule("dl.kv", &[("display", "grid"), ("grid-template-columns", "160px 1fr"), ("gap", "8px 16px"), ("margin", "0")]),
    Rule("dl.kv dt", &[("color", "var(--on-surface-variant)")]),
    Rule("dl.kv dd", &[("margin", "0"), ("word-break", "break-word")]),
    // --- buttons ------------------------------------------------------------------
    Rule(
        ".btn",
        &[
            ("display", "inline-flex"),
            ("align-items", "center"),
            ("justify-content", "center"),
            ("gap", "8px"),
            ("height", "40px"),
            ("padding", "0 24px"),
            ("border-radius", "20px"),
            ("border", "0"),
            ("cursor", "pointer"),
            ("font", "500 14px/20px var(--font)"),
            ("letter-spacing", ".1px"),
            ("background", "var(--primary)"),
            ("color", "var(--on-primary)"),
            ("text-decoration", "none"),
            ("white-space", "nowrap"),
            ("position", "relative"),
        ],
    ),
    Rule(
        ".btn:hover",
        &[
            ("text-decoration", "none"),
            ("box-shadow", "var(--shadow-1)"),
            ("filter", "brightness(1.06)"),
        ],
    ),
    Rule(".btn:active", &[("filter", "brightness(.95)")]),
    Rule(".btn svg.i", &[("width", "18px"), ("height", "18px"), ("margin-left", "-8px")]),
    Rule(".btn.tonal", &[("background", "var(--secondary-container)"), ("color", "var(--on-secondary-container)")]),
    Rule(
        ".btn.outlined",
        &[
            ("background", "transparent"),
            ("color", "var(--primary)"),
            ("border", "1px solid var(--outline)"),
        ],
    ),
    Rule(".btn.text", &[("background", "transparent"), ("color", "var(--primary)"), ("padding", "0 12px")]),
    Rule(".btn.danger", &[("background", "var(--error)"), ("color", "var(--on-error)")]),
    Rule(".btn.danger-text", &[("background", "transparent"), ("color", "var(--error)"), ("padding", "0 12px")]),
    Rule(
        ".btn.outlined:hover, .btn.text:hover, .btn.danger-text:hover",
        &[
            ("box-shadow", "none"),
            ("background", "var(--state-hover)"),
            ("filter", "none"),
        ],
    ),
    Rule(".btn.small", &[("height", "32px"), ("padding", "0 14px"), ("font-size", "13px")]),
    Rule(".btn.wide", &[("width", "100%")]),
    Rule(
        ".icon-btn",
        &[
            ("width", "40px"),
            ("height", "40px"),
            ("border-radius", "20px"),
            ("border", "0"),
            ("padding", "0"),
            ("display", "inline-grid"),
            ("place-items", "center"),
            ("cursor", "pointer"),
            ("background", "transparent"),
            ("color", "var(--on-surface-variant)"),
        ],
    ),
    Rule(".icon-btn:hover", &[("background", "var(--state-hover)")]),
    Rule(".row", &[("display", "flex"), ("align-items", "center"), ("gap", "8px"), ("flex-wrap", "wrap")]),
    Rule(".row.end", &[("justify-content", "flex-end")]),
    Rule(".form-grid > .row.end", &[("grid-column", "1 / -1")]),
    Rule(".inline", &[("display", "inline"), ("margin", "0")]),
    // --- forms -------------------------------------------------------------------
    Rule(".field", &[("display", "flex"), ("flex-direction", "column"), ("gap", "4px"), ("margin-bottom", "16px")]),
    Rule(
        ".field label",
        &[
            ("font-size", "12px"),
            ("line-height", "16px"),
            ("font-weight", "500"),
            ("letter-spacing", ".4px"),
            ("color", "var(--on-surface-variant)"),
        ],
    ),
    Rule(".field .help", &[("font-size", "12px"), ("line-height", "16px"), ("color", "var(--on-surface-variant)")]),
    Rule(
        "input[type=text], input[type=password], input[type=number], input[type=search], input[type=date], select, textarea",
        &[
            ("font", "400 16px/24px var(--font)"),
            ("letter-spacing", ".5px"),
            ("color", "var(--on-surface)"),
            ("background", "transparent"),
            ("height", "56px"),
            ("padding", "0 16px"),
            ("border", "1px solid var(--outline)"),
            ("border-radius", "4px"),
            ("outline", "none"),
            ("width", "100%"),
        ],
    ),
    Rule("textarea", &[("height", "auto"), ("min-height", "88px"), ("padding", "12px 16px"), ("resize", "vertical")]),
    Rule("select", &[("appearance", "auto")]),
    Rule("input:hover, select:hover, textarea:hover", &[("border-color", "var(--on-surface)")]),
    Rule("input:focus, select:focus, textarea:focus", &[("border", "2px solid var(--primary)"), ("padding", "0 15px")]),
    Rule("textarea:focus", &[("padding", "11px 15px")]),
    Rule(
        "input.code",
        &[
            ("font-family", "var(--mono)"),
            ("font-size", "22px"),
            ("letter-spacing", "6px"),
            ("text-align", "center"),
        ],
    ),
    Rule(".compact input, .compact select", &[("height", "40px"), ("font-size", "14px")]),
    Rule(
        ".filters",
        &[
            ("display", "flex"),
            ("gap", "12px"),
            ("flex-wrap", "wrap"),
            ("align-items", "flex-end"),
            ("margin-bottom", "16px"),
        ],
    ),
    Rule(".filters .field", &[("margin", "0"), ("min-width", "160px")]),
    Rule(".filters .field.grow", &[("flex", "1"), ("min-width", "220px")]),
    Rule(".form-grid", &[("display", "grid"), ("grid-template-columns", "1fr 1fr"), ("gap", "0 16px")]),
    Media("@media (max-width: 720px)", &[
        Rule(".form-grid", &[("grid-template-columns", "1fr")]),
    ]),
    Rule(
        "input[type=checkbox]",
        &[
            ("width", "18px"),
            ("height", "18px"),
            ("margin", "0"),
            ("accent-color", "var(--primary)"),
            ("flex", "none"),
            ("cursor", "pointer"),
        ],
    ),
    Rule(
        "label.check",
        &[
            ("display", "flex"),
            ("align-items", "center"),
            ("gap", "12px"),
            ("min-height", "40px"),
            ("cursor", "pointer"),
        ],
    ),
    Rule(
        "label.check span.sub",
        &[
            ("display", "block"),
            ("font-size", "12px"),
            ("line-height", "16px"),
            ("color", "var(--on-surface-variant)"),
        ],
    ),
    Rule(
        ".checks",
        &[
            ("display", "grid"),
            ("grid-template-columns", "repeat(auto-fill, minmax(200px, 1fr))"),
            ("gap", "0 16px"),
            ("margin-bottom", "12px"),
        ],
    ),
    Rule("td.pick, th.pick", &[("width", "1%"), ("padding-right", "0")]),
    Rule(
        ".bulk",
        &[
            ("display", "flex"),
            ("align-items", "center"),
            ("gap", "12px"),
            ("flex-wrap", "wrap"),
            ("background", "var(--surface-container)"),
            ("border-radius", "12px"),
            ("padding", "8px 12px 8px 16px"),
            ("margin-bottom", "12px"),
        ],
    ),
    Rule(".bulk .lbl", &[("color", "var(--on-surface-variant)"), ("font-size", "14px")]),
    Rule(".bulk select", &[("height", "40px"), ("font-size", "14px"), ("width", "auto"), ("min-width", "180px")]),
    Rule(".chips", &[("display", "flex"), ("flex-wrap", "wrap"), ("gap", "6px")]),
    Rule(".inline-note", &[("display", "flex"), ("gap", "4px"), ("align-items", "center"), ("min-width", "180px")]),
    Rule(".inline-note input", &[("padding", "4px 8px"), ("min-height", "32px"), ("font-size", "13px")]),
    Rule(".top-files", &[("margin", "0 0 16px"), ("padding", "12px 16px")]),
    Rule(".top-files summary", &[("cursor", "pointer"), ("display", "flex"), ("gap", "8px"), ("align-items", "center"), ("font-weight", "500")]),
    Rule(".top-files table", &[("margin-top", "8px")]),
    Rule(".filter-chips", &[("margin", "0 0 12px")]),
    Rule("a.chip", &[("text-decoration", "none"), ("color", "inherit")]),
    Rule(".tag-c0", &[("background", "#e53935"), ("color", "#fff")]),
    Rule(".tag-c1", &[("background", "#d81b60"), ("color", "#fff")]),
    Rule(".tag-c2", &[("background", "#8e24aa"), ("color", "#fff")]),
    Rule(".tag-c3", &[("background", "#3949ab"), ("color", "#fff")]),
    Rule(".tag-c4", &[("background", "#1e88e5"), ("color", "#fff")]),
    Rule(".tag-c5", &[("background", "#00acc1"), ("color", "#fff")]),
    Rule(".tag-c6", &[("background", "#00897b"), ("color", "#fff")]),
    Rule(".tag-c7", &[("background", "#43a047"), ("color", "#fff")]),
    Rule(".tag-c8", &[("background", "#c0ca33"), ("color", "#1b1b1b")]),
    Rule(".tag-c9", &[("background", "#ffb300"), ("color", "#1b1b1b")]),
    Rule(".tag-c10", &[("background", "#fb8c00"), ("color", "#1b1b1b")]),
    Rule(".tag-c11", &[("background", "#6d4c41"), ("color", "#fff")]),
    Rule(".explain", &[("margin", "0 0 16px"), ("padding-left", "20px"), ("color", "var(--on-surface-variant)")]),
    Rule(".explain li", &[("margin", "4px 0")]),
    Rule("fieldset", &[("border", "0"), ("margin", "0"), ("padding", "0"), ("min-width", "0")]),
    Rule(
        ".settings-grid",
        &[
            ("display", "grid"),
            ("grid-template-columns", "repeat(auto-fill, minmax(280px, 1fr))"),
            ("gap", "0 20px"),
        ],
    ),
    Rule(".card.span", &[("grid-column", "1 / -1")]),
    // --- tabs ------------------------------------------------------------------------
    Rule(
        ".tabs",
        &[
            ("display", "flex"),
            ("border-bottom", "1px solid var(--outline-variant)"),
            ("margin-bottom", "16px"),
            ("overflow-x", "auto"),
        ],
    ),
    Rule(
        ".tabs a",
        &[
            ("display", "flex"),
            ("align-items", "center"),
            ("gap", "8px"),
            ("height", "48px"),
            ("padding", "0 20px"),
            ("position", "relative"),
            ("color", "var(--on-surface-variant)"),
            ("font-weight", "500"),
            ("letter-spacing", ".1px"),
            ("white-space", "nowrap"),
        ],
    ),
    Rule(".tabs a:hover", &[("background", "var(--state-hover)"), ("text-decoration", "none")]),
    Rule(".tabs a.on", &[("color", "var(--primary)")]),
    Rule(
        ".tabs a.on::after",
        &[
            ("content", "\"\""),
            ("position", "absolute"),
            ("left", "12px"),
            ("right", "12px"),
            ("bottom", "0"),
            ("height", "3px"),
            ("border-radius", "3px 3px 0 0"),
            ("background", "var(--primary)"),
        ],
    ),
    // --- messages -------------------------------------------------------------------
    Rule(
        ".banner",
        &[
            ("display", "flex"),
            ("align-items", "center"),
            ("gap", "12px"),
            ("padding", "12px 16px"),
            ("border-radius", "12px"),
            ("margin-bottom", "16px"),
        ],
    ),
    Rule(".banner.ok", &[("background", "var(--success-container)"), ("color", "var(--on-success-container)")]),
    Rule(".banner.err", &[("background", "var(--error-container)"), ("color", "var(--on-error-container)")]),
    Rule(".banner.info", &[("background", "var(--secondary-container)"), ("color", "var(--on-secondary-container)")]),
    Rule(
        ".secret",
        &[
            ("font-family", "var(--mono)"),
            ("font-size", "14px"),
            ("letter-spacing", "0"),
            ("background", "var(--surface-container-highest)"),
            ("border-radius", "8px"),
            ("padding", "12px 16px"),
            ("word-break", "break-all"),
            ("user-select", "all"),
        ],
    ),
    Rule(
        ".codes",
        &[
            ("display", "grid"),
            ("grid-template-columns", "repeat(2, max-content)"),
            ("gap", "6px 32px"),
            ("font-family", "var(--mono)"),
            ("font-size", "15px"),
        ],
    ),
    Rule(
        ".qr",
        &[
            ("background", "#fff"),
            ("border-radius", "12px"),
            ("padding", "8px"),
            ("width", "216px"),
            ("height", "216px"),
        ],
    ),
    Rule(".qr svg", &[("width", "200px"), ("height", "200px"), ("display", "block")]),
    // --- menus without JavaScript (details/summary) ----------------------------------
    Rule("details.menu", &[("position", "relative"), ("display", "inline-block")]),
    Rule("details.menu > summary", &[("list-style", "none")]),
    Rule("details.menu > summary::-webkit-details-marker", &[("display", "none")]),
    Rule(
        "details.menu[open] > .pop",
        &[
            ("position", "absolute"),
            ("right", "0"),
            ("top", "44px"),
            ("z-index", "10"),
            ("min-width", "220px"),
            ("padding", "8px 0"),
            ("border-radius", "4px"),
            ("background", "var(--surface-container)"),
            ("box-shadow", "var(--shadow-3)"),
        ],
    ),
    Rule(".pop form", &[("margin", "0")]),
    Rule(
        ".pop button, .pop a",
        &[
            ("display", "flex"),
            ("align-items", "center"),
            ("gap", "12px"),
            ("width", "100%"),
            ("height", "48px"),
            ("padding", "0 12px"),
            ("border", "0"),
            ("background", "transparent"),
            ("cursor", "pointer"),
            ("font", "400 14px/20px var(--font)"),
            ("color", "var(--on-surface)"),
            ("text-align", "left"),
        ],
    ),
    Rule(".pop button:hover, .pop a:hover", &[("background", "var(--state-hover)"), ("text-decoration", "none")]),
    Rule(".pop .danger", &[("color", "var(--error)")]),
    // --- login page ---------------------------------------------------------------------
    Rule(
        ".center",
        &[
            ("min-height", "100vh"),
            ("display", "grid"),
            ("place-items", "center"),
            ("padding", "24px"),
            ("background", "var(--surface-container)"),
        ],
    ),
    Rule(
        ".login",
        &[
            ("width", "100%"),
            ("max-width", "400px"),
            ("background", "var(--surface-container-low)"),
            ("border-radius", "28px"),
            ("padding", "40px 32px 32px"),
            ("box-shadow", "var(--shadow-1)"),
        ],
    ),
    Rule(
        ".login .logo",
        &[
            ("width", "56px"),
            ("height", "56px"),
            ("margin-bottom", "20px"),
            ("display", "grid"),
            ("place-items", "center"),
            ("border-radius", "16px"),
            ("background", "var(--primary-container)"),
            ("color", "var(--on-primary-container)"),
        ],
    ),
    Rule(".login h1", &[("font-size", "24px"), ("line-height", "32px"), ("margin-bottom", "4px")]),
    Rule(".login p.muted", &[("margin", "0 0 24px")]),
    Rule(".login .btn", &[("margin-top", "8px")]),
    Rule(".login p.foot", &[("margin", "24px 0 0")]),
    Rule(".login .forgot", &[("margin", "-8px 0 8px"), ("text-align", "right"), ("font-size", "14px")]),
    Rule(
        ".login .or",
        &[
            ("display", "flex"),
            ("align-items", "center"),
            ("gap", "12px"),
            ("margin", "20px 0 12px"),
            ("color", "var(--on-surface-variant)"),
            ("font-size", "14px"),
        ],
    ),
    Rule(
        ".login .or::before, .login .or::after",
        &[
            ("content", "\"\""),
            ("flex", "1"),
            ("border-top", "1px solid var(--outline-variant)"),
        ],
    ),
    Rule(".login .sso", &[("display", "flex"), ("flex-direction", "column"), ("gap", "8px")]),
    Rule(".login .sso .btn", &[("margin-top", "0")]),
    Rule(".login .resend .btn", &[("margin-top", "4px")]),
    Rule(".login dl.kv", &[("grid-template-columns", "80px 1fr"), ("margin-bottom", "16px")]),
    Rule(".login .banner", &[("text-align", "left")]),
    Rule(
        ".devcode",
        &[
            ("font-family", "var(--mono)"),
            ("font-size", "32px"),
            ("line-height", "40px"),
            ("letter-spacing", "4px"),
            ("text-align", "center"),
            ("background", "var(--surface-container-highest)"),
            ("border-radius", "12px"),
            ("padding", "12px"),
            ("margin", "4px 0 16px"),
        ],
    ),
    Rule("table.compact td", &[("padding", "8px 8px 8px 0"), ("white-space", "normal")]),
    Rule("table.compact td.actions", &[("white-space", "nowrap")]),
    Rule(".card h3 .i", &[("vertical-align", "-6px")]),
    Rule(".foot", &[("margin-top", "24px"), ("text-align", "center")]),
    Media("@media (max-width: 720px)", &[
        Rule(".app", &[("flex-direction", "column"), ("background", "var(--surface)")]),
        Rule(
            ".rail",
            &[
                ("position", "static"),
                ("width", "100%"),
                ("height", "auto"),
                ("flex-direction", "row"),
                ("padding", "8px"),
            ],
        ),
        Rule(".rail .logo", &[("display", "none")]),
        Rule(".rail nav", &[("flex-direction", "row")]),
        Rule(".main", &[("padding", "16px")]),
    ]),
    Rule(".row.actions", &[("margin", "4px 0 16px")]),
    Rule(
        "textarea.mono",
        &[
            ("font-family", "ui-monospace, \"SF Mono\", Menlo, Consolas, \"Liberation Mono\", monospace"),
            ("font-size", "13px"),
            ("line-height", "20px"),
        ],
    ),
    Rule(".row.bottom", &[("align-items", "flex-end")]),
    Rule(".row.bottom > .field", &[("margin-bottom", "0")]),
    Rule(".row.bottom > .btn", &[("margin-bottom", "8px")]),
    Rule("form.gap", &[("margin-top", "16px")]),
    // Custom clients: accent swatches and logo
    Rule(".swatches", &[("display", "flex"), ("flex-wrap", "wrap"), ("gap", "8px"), ("margin", "4px 0 12px")]),
    Rule(
        ".swatches label",
        &[
            ("display", "flex"),
            ("align-items", "center"),
            ("gap", "6px"),
            ("cursor", "pointer"),
            ("padding", "4px 10px 4px 6px"),
            ("border-radius", "16px"),
            ("border", "1px solid var(--outline-variant)"),
            ("font-size", "13px"),
        ],
    ),
    Rule(
        ".swatches label:has(input:checked)",
        &[
            ("border", "2px solid var(--primary)"),
            ("padding", "3px 9px 3px 5px"),
        ],
    ),
    Rule(".swatches input", &[("margin", "0"), ("accent-color", "var(--primary)")]),
    Rule(
        "img.swatch",
        &[
            ("width", "18px"),
            ("height", "18px"),
            ("border-radius", "50%"),
            ("vertical-align", "middle"),
            ("flex", "none"),
        ],
    ),
    Rule(
        "img.logo-preview",
        &[
            ("max-width", "160px"),
            ("max-height", "64px"),
            ("display", "block"),
            ("margin", "4px 0 8px"),
            ("border-radius", "8px"),
            ("background", "var(--surface-container)"),
            ("padding", "6px"),
        ],
    ),
    Rule(
        "input[type=file]",
        &[
            ("font", "inherit"),
            ("font-size", "14px"),
            ("margin", "4px 0"),
            ("color", "var(--on-surface-variant)"),
        ],
    ),
    Rule(".downloads", &[("display", "flex"), ("flex-wrap", "wrap"), ("gap", "6px")]),
    Rule(".downloads a.btn", &[("height", "32px"), ("padding", "0 12px"), ("font-size", "13px")]),
    Rule(".cards.wide-first", &[("grid-template-columns", "minmax(0, 2fr) minmax(300px, 1fr)")]),
    Media("@media (max-width: 900px)", &[
        Rule(".cards.wide-first", &[("grid-template-columns", "1fr")]),
    ]),
    // Web client (/web/)
    Rule("[hidden]", &[("display", "none !important")]),
    Rule(".web-client", &[("display", "flex"), ("flex-direction", "column"), ("gap", "16px")]),
    Rule(".web-connect", &[("max-width", "640px")]),
    Rule(".web-client.connecting .web-connect, .web-client.live .web-connect", &[("display", "none")]),
    Rule(".web-msg", &[("margin", "8px 0 0"), ("color", "var(--error)")]),
    Rule(".web-msg:empty", &[("display", "none")]),
    Rule(".web-session", &[("display", "flex"), ("flex-direction", "column"), ("gap", "8px"), ("min-height", "0")]),
    Rule(
        ".web-bar",
        &[
            ("display", "flex"),
            ("flex-wrap", "wrap"),
            ("align-items", "center"),
            ("gap", "8px 12px"),
            ("padding", "8px 12px"),
            ("border-radius", "16px"),
            ("background", "var(--surface-container)"),
        ],
    ),
    Rule(".web-bar input[type=text], .web-bar input[type=password]", &[("flex", "1"), ("min-width", "160px")]),
    Rule("label.check.compact", &[("min-height", "32px"), ("gap", "8px")]),
    Rule(".web-bar .grow", &[("flex", "1")]),
    Rule(
        ".web-screen",
        &[
            ("position", "relative"),
            ("display", "flex"),
            ("justify-content", "center"),
            ("align-items", "flex-start"),
            ("background", "#000"),
            ("border-radius", "12px"),
            ("overflow", "hidden"),
            ("min-height", "240px"),
        ],
    ),
    Rule(
        ".web-screen canvas",
        &[
            ("display", "block"),
            ("width", "auto"),
            ("height", "auto"),
            ("max-width", "100%"),
            ("max-height", "calc(100vh - 250px)"),
            ("outline", "none"),
            ("cursor", "default"),
        ],
    ),
    Rule(".web-screen:fullscreen", &[("max-height", "none"), ("border-radius", "0"), ("align-items", "center")]),
    Rule(".web-screen:fullscreen canvas", &[("max-height", "100vh"), ("width", "auto")]),
    Rule(".web-client.view-only .web-screen canvas", &[("cursor", "not-allowed")]),
    Rule(".web-client.view-only .web-type, .web-client.view-only #w-cad", &[("display", "none")]),
    Rule(
        ".web-client.connecting .web-screen::after",
        &[
            ("content", "\"Connecting…\""),
            ("position", "absolute"),
            ("inset", "0"),
            ("display", "grid"),
            ("place-items", "center"),
            ("color", "#fff"),
            ("background", "rgba(0, 0, 0, .55)"),
            ("font-size", "16px"),
        ],
    ),
    Rule(".web-anon", &[("max-width", "1200px"), ("margin", "0 auto"), ("padding", "24px")]),
    Rule(".web-bar select", &[("min-height", "32px"), ("border-radius", "8px"), ("padding", "0 8px")]),
    Rule(
        ".web-panel",
        &[
            ("display", "flex"),
            ("flex-direction", "column"),
            ("gap", "8px"),
            ("padding", "8px 12px 12px"),
            ("border-radius", "16px"),
            ("background", "var(--surface-container)"),
        ],
    ),
    Rule(".web-panel .web-bar", &[("padding", "0"), ("background", "none")]),
    Rule(".web-panel-head", &[("display", "flex"), ("flex-wrap", "wrap"), ("align-items", "center"), ("gap", "8px")]),
    Rule(".web-panel-head .grow", &[("flex", "1")]),
    Rule(
        ".web-chat-log",
        &[
            ("max-height", "180px"),
            ("overflow-y", "auto"),
            ("display", "flex"),
            ("flex-direction", "column"),
            ("gap", "4px"),
        ],
    ),
    Rule(".web-chat-log:empty::before", &[("content", "\"No messages yet\""), ("color", "var(--on-surface-variant)")]),
    Rule(".web-chat-log p", &[("margin", "0"), ("overflow-wrap", "anywhere")]),
    Rule(".web-chat-log .me", &[("color", "var(--on-surface-variant)")]),
    Rule(
        ".web-files",
        &[
            ("list-style", "none"),
            ("margin", "0"),
            ("padding", "0"),
            ("max-height", "260px"),
            ("overflow-y", "auto"),
        ],
    ),
    Rule(
        ".web-files li",
        &[
            ("display", "flex"),
            ("align-items", "center"),
            ("gap", "12px"),
            ("padding", "4px 8px"),
            ("border-radius", "8px"),
        ],
    ),
    Rule(".web-files li:hover", &[("background", "var(--surface-container-high)")]),
    Rule(".web-files button", &[("all", "unset"), ("cursor", "pointer"), ("flex", "1"), ("overflow-wrap", "anywhere")]),
    Rule(".web-files button:focus-visible", &[("outline", "2px solid var(--primary)"), ("border-radius", "4px")]),
    Rule(
        ".web-files .size",
        &[
            ("color", "var(--on-surface-variant)"),
            ("font-size", "12px"),
            ("white-space", "nowrap"),
        ],
    ),
    Rule("#w-files-msg:empty", &[("display", "none")]),
    Rule(
        ".web-client .badge-dot::after",
        &[
            ("content", "\"\""),
            ("display", "inline-block"),
            ("width", "8px"),
            ("height", "8px"),
            ("margin-left", "6px"),
            ("border-radius", "50%"),
            ("background", "var(--primary)"),
        ],
    ),
];

#[cfg(test)]
mod tests {
    #[test]
    fn renders_every_rule() {
        let css = super::css();
        assert!(css.starts_with(":root {\n  color-scheme: light dark;\n"));
        assert_eq!(css.matches('{').count(), css.matches('}').count());
        assert!(css.contains("@media (prefers-color-scheme: dark) {\n  :root {\n"));
    }
}
