# Exfiltration from a `style` attribute only

This is the lane for an injection that gets no selectors and no stylesheet
import — you control a `style` attribute and nothing else. That describes a
large share of real sanitizer output, because DOMPurify keeps `style` in its
default `ALLOWED_ATTR` and many webmail/richtext filters allow it with a
property blocklist.

**Chromium only** at the time of writing (`if()` support). Check the victim
browser before promising anything.

## The mechanism

`attr()` reads the element's own attribute into a custom property, `if()`
compares it, and `image-set()` turns the chosen value into a request:

```html
<div style='--val:attr(title);
            --steal:if(style(--val:"1"): url(/1); else: url(/2));
            background:image-set(var(--steal))' title=1>test</div>
```

Three things make or break it:

- **The comparison needs double quotes.** `style(--val:'1')` does not match;
  `style(--val:"1")` does. Unlike JavaScript, CSS does not treat the quote
  styles as interchangeable here. Carry the opposite quote on the attribute
  itself, as above.
- **`image-set()` is the request trigger**, not `url()` alone, because a custom
  property holding a bare `url()` will not be consumed as a background image.
- **A bare string works too.** Luke Jahnke's reduction drops `url()`
  entirely — `if(style(--val:"1"): "/1"; else: "/2")` — which shortens the
  payload when you are fighting a length cap.

## Chaining to read more than one value

`if()` nests, so you can test a list of candidates in one attribute:

```html
<div style='--val: attr(data-uid);
  --steal: if(style(--val:"1"): url(/1);
          else: if(style(--val:"2"): url(/2);
          else: if(style(--val:"3"): url(/3); else: url(/other))));
  background: image-set(var(--steal));' data-uid='1'></div>
```

This is an equality test per branch, not a prefix search, so it suits
low-cardinality values — numeric user IDs, usernames, tenant slugs, plan names,
role names, short status codes. It does not scale to an opaque token: you are
enumerating the whole value space, not narrowing it character by character.

Practical sizing: decide what the value *could* be before you write branches.
A `data-uid` in a known range, or a username you can seed from the application
itself, is a few hundred branches. A random secret is not reachable this way.
PortSwigger's Burp Custom Action generates the chains; Intruder brute-forces
the candidate list.

## What to look for on a target

Any element whose own attributes carry something you do not know, where you
also control that element's `style`. The usual source is a sanitizer that
preserves both attacker markup and `style` on the same tag — then you inject the
element yourself and point `attr()` at a neighbouring attribute you cannot read
directly only if it is on the *same* element. `attr()` is element-local: it
reads the element the style sits on, not an ancestor or sibling. If the value
you want lives elsewhere, you need selectors, which means
`exfiltration-techniques.md` instead.
