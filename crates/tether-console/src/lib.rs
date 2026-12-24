//! The web console's only behaviours in the browser. Every page works
//! without them (forms post to the server); they only:
//! - ask before a destructive action: a form with `data-confirm="…"` shows
//!   that question first and isn't sent on Cancel;
//! - add Copy: a button with `data-copy="id"` copies that element's text
//!   and says "Copied" for a moment;
//! - close an open menu (`details.menu`) when you click elsewhere.

#[cfg(target_arch = "wasm32")]
mod web {
    use wasm_bindgen::{prelude::*, JsCast};
    use web_sys::{Element, Event};

    #[wasm_bindgen(start)]
    pub fn start() -> Result<(), JsValue> {
        let doc = web_sys::window().ok_or("no window")?.document().ok_or("no document")?;
        listen(&doc, "submit", confirm)?;
        listen(&doc, "click", copy)?;
        listen(&doc, "click", close_menus)?;
        Ok(())
    }

    fn listen(doc: &web_sys::Document, kind: &str, f: fn(Event)) -> Result<(), JsValue> {
        let cb = Closure::<dyn FnMut(Event)>::new(f);
        doc.add_event_listener_with_callback(kind, cb.as_ref().unchecked_ref())?;
        // The listeners stay for the page's life.
        cb.forget();
        Ok(())
    }

    fn target(e: &Event) -> Option<Element> {
        e.target()?.dyn_into::<Element>().ok()
    }

    fn confirm(e: Event) {
        let Some(form) = target(&e) else { return };
        let Some(msg) = form.get_attribute("data-confirm") else { return };
        let ok = web_sys::window().and_then(|w| w.confirm_with_message(&msg).ok()).unwrap_or(true);
        if !ok {
            e.prevent_default();
        }
    }

    fn copy(e: Event) {
        let Some(button) = target(&e).and_then(|t| t.closest("[data-copy]").ok().flatten()) else { return };
        let Some(window) = web_sys::window() else { return };
        let Some(id) = button.get_attribute("data-copy") else { return };
        let Some(el) = window.document().and_then(|d| d.get_element_by_id(&id)) else { return };
        let text = el.text_content().unwrap_or_default();
        // `navigator.clipboard` exists only on secure pages (https or
        // localhost); a console over plain http has none.
        let nav: JsValue = window.navigator().into();
        let clip = js_sys::Reflect::get(&nav, &"clipboard".into()).ok().filter(|v| v.is_object());
        let write = clip.as_ref().and_then(|c| js_sys::Reflect::get(c, &"writeText".into()).ok()).and_then(|f| f.dyn_into::<js_sys::Function>().ok());
        let promise = match (clip, write) {
            (Some(c), Some(f)) => f.call1(&c, &JsValue::from_str(text.trim())).ok().and_then(|p| p.dyn_into::<js_sys::Promise>().ok()),
            _ => None,
        };
        let Some(promise) = promise else {
            fallback(&button, &el);
            return;
        };
        let b2 = button.clone();
        let done = Closure::once(move |_: JsValue| say(&b2, "Copied"));
        let failed = Closure::once(move |_: JsValue| fallback(&button, &el));
        let _ = promise.then2(&done, &failed);
        done.forget();
        failed.forget();
    }

    /// Without the clipboard API: select the text and ask the browser to
    /// copy it (the older way); if even that is refused, the text stays
    /// selected for Ctrl+C.
    fn fallback(button: &Element, el: &Element) {
        let Some(window) = web_sys::window() else { return };
        let w: JsValue = window.clone().into();
        let call = |obj: &JsValue, name: &str, args: &js_sys::Array| -> Option<JsValue> {
            let f = js_sys::Reflect::get(obj, &name.into()).ok()?.dyn_into::<js_sys::Function>().ok()?;
            f.apply(obj, args).ok()
        };
        let selected = call(&w, "getSelection", &js_sys::Array::new())
            .filter(|s| s.is_object())
            .and_then(|s| call(&s, "selectAllChildren", &js_sys::Array::of1(el)))
            .is_some();
        let doc: Option<JsValue> = window.document().map(Into::into);
        let copied = selected && doc.and_then(|d| call(&d, "execCommand", &js_sys::Array::of1(&"copy".into()))).and_then(|v| v.as_bool()).unwrap_or(false);
        say(button, if copied { "Copied" } else if selected { "Press Ctrl+C" } else { "Couldn't copy" });
    }

    /// Show a word on the button for a moment.
    fn say(button: &Element, word: &str) {
        let old = button.text_content().unwrap_or_default();
        button.set_text_content(Some(word));
        let b = button.clone();
        let back = Closure::once(move || b.set_text_content(Some(&old)));
        if let Some(w) = web_sys::window() {
            let _ = w.set_timeout_with_callback_and_timeout_and_arguments_0(back.as_ref().unchecked_ref(), 1500);
        }
        back.forget();
    }

    fn close_menus(e: Event) {
        let Some(doc) = web_sys::window().and_then(|w| w.document()) else { return };
        let clicked = e.target().and_then(|t| t.dyn_into::<web_sys::Node>().ok());
        let Ok(open) = doc.query_selector_all("details.menu[open]") else { return };
        for i in 0..open.length() {
            let Some(d) = open.item(i).and_then(|n| n.dyn_into::<Element>().ok()) else { continue };
            if !d.contains(clicked.as_ref()) {
                let _ = d.remove_attribute("open");
            }
        }
    }
}
