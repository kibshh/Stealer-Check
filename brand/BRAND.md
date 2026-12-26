<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../seccon/static/brand/logo-dark.svg">
  <img src="logo-light.svg" alt="Cooked Raccoon" height="80">
</picture>

# Cooked Raccoon brand guide

**Tagline:** *Is your security cooked?*

## The idea
Most account takeovers today don't need your password. Infostealer malware copies the browser's session **cookies** and the attacker walks straight in. Cooked Raccoon checks what a thief could take from your computer and tells you how to fix it.

The mascot is a **raccoon in a hoodie**: the animal with a bandit's mask that rummages through everything, gone white-hat. *It takes a thief to catch a thief.* "Cooked" plays on two meanings: internet slang for *done for* ("you're cooked"), and cookies, which are baked.

**Personality:** hacker-cool, cheeky, on your side. It jokes about the situation, never about the user.

## Name
- Write **Cooked Raccoon**: two words, both capitalised, double "c" in Raccoon.
- The Python package, the terminal command and the data folder stay **`seccon`**. Renaming the data folder would lose everyone's scan history.
- Check that the name is free (trademark search) before using it outside this repository.

## Logo
| File | Use |
|---|---|
| [`seccon/static/brand/logo-dark.svg`](../seccon/static/brand/logo-dark.svg) | Dark backgrounds (the dashboard sidebar) |
| [`logo-light.svg`](logo-light.svg) | Light backgrounds (README, documents) |
| [`wordmark-dark.svg`](wordmark-dark.svg), [`wordmark-light.svg`](wordmark-light.svg) | The name alone, when the icon is already nearby |
| [`seccon/static/brand/icon.svg`](../seccon/static/brand/icon.svg) | App icon and favicon |

<img src="../seccon/static/brand/icon.svg" alt="App icon" height="64"> <picture><source media="(prefers-color-scheme: dark)" srcset="wordmark-dark.svg"><img src="wordmark-light.svg" alt="Wordmark" height="64"></picture>

- **Wordmark:** "COOKED" above "RACCOON" in Space Grotesk Bold. COOKED is letter-spaced to exactly RACCOON's width. On dark, COOKED is mint and RACCOON is white; on light, COOKED is deep mint and RACCOON is ink. The letters are outlines, so the files don't need the font.
- **Clear space:** at least the height of the letter "C" on every side.
- **Minimum size:** the logo 32 px high, the icon 16 px.
- **In Markdown** (README, docs), use `<picture>` with a `prefers-color-scheme: dark` source so GitHub's dark theme gets the dark logo (see the top of README.md).
- **Don't:** recolour the raccoon, stretch or rotate the logo, put the dark logo on a light background, add shadows or outlines, or retype the wordmark in another font.

## Mascot moods
Every state has a mood. The dashboard picks one automatically.

| | Mood | Used when |
|---|---|---|
| <img src="../seccon/static/brand/raccoon-default.svg" alt="" width="72"> | `default` | Nothing scanned yet, or only MEDIUM/LOW findings left |
| <img src="../seccon/static/brand/raccoon-scanning.svg" alt="" width="72"> | `scanning` | A check is running |
| <img src="../seccon/static/brand/raccoon-clear.svg" alt="" width="72"> | `clear` | Nothing MEDIUM or worse |
| <img src="../seccon/static/brand/raccoon-alarmed.svg" alt="" width="72"> | `alarmed` | At least one HIGH finding |
| <img src="../seccon/static/brand/raccoon-cooked.svg" alt="" width="72"> | `cooked` | At least one CRITICAL finding |

The Overview shows the mood for all results combined (`mascot-hero`, 150 px). Each check card shows its own mood next to "Last run" (`mascot-card`, 40 px). Cards with only MEDIUM findings show no raccoon, so "clear" keeps its meaning.

**Rules:** the raccoon reacts and never mocks. The `cooked` mood is for real CRITICAL findings only. Don't use the mascot inside finding texts or instructions.

## Colours
Mint is the signature colour: it means *safe, go, ours*. Coral is the alarm colour, used sparingly (the exclamation mark, the critical red).

| Name | Hex | Role |
|---|---|---|
| Mint | `#2EE6A8` | Accent on dark, primary buttons, the "clear" colour |
| Deep mint | `#0A7D59` | Links and accent text on light backgrounds |
| Ink | `#0B1012` | Dark background, sidebar, icon tile |
| Coral | `#FF6F59` | Alarm accents |
| Fur grey | `#9AA7AD` | Mascot only |

The dashboard follows the system's light or dark setting. The sidebar stays dark in both. Every text colour passes WCAG AA (4.5:1) on its background.

| Token (`style.css`) | Light | Dark |
|---|---|---|
| `--bg` | `#F2F6F5` | `#0B1012` |
| `--panel` | `#FFFFFF` | `#121A1D` |
| `--text` | `#0E1A1C` | `#E4F0EC` |
| `--muted` | `#55676A` | `#8DA19D` |
| `--line` | `#D8E2DF` | `#223036` |
| `--accent` | `#0A7D59` | `#2EE6A8` |
| `--critical` | `#C0261B` | `#FF6B5E` |
| `--high` | `#B23F06` | `#FF9447` |
| `--medium` | `#8A5E00` | `#FFC53D` |
| `--low` | `#2160AE` | `#7CB7FF` |
| `--ok` | `#0A7D59` | `#2EE6A8` |

Use the variables in templates and CSS, never raw hex values.

## Typography
All fonts are bundled in `seccon/static/fonts/` (the app loads nothing from the internet). Both families use the SIL Open Font License; the licence texts sit next to the files.

| Font | Weights | Used for |
|---|---|---|
| **Space Grotesk** | 500, 700 | Headings, buttons, the score, the wordmark |
| **JetBrains Mono** | 400, 700 | Severity badges, tags, table headers, counts, page prompts, mood lines, code and commands |
| System sans-serif | — | Body text, findings and instructions, which must be comfortable to read |

## Severities
The label always comes first and stays plain, because urgency must never be confusing. A small "doneness" hint follows it:

| Label | Hint | Meaning (see USAGE.md) |
|---|---|---|
| CRITICAL | · cooked | Probably compromised right now |
| HIGH | · burning | Easy win for an attacker, fix within days |
| MEDIUM | · toasty | Real weakness, fix within weeks |
| LOW | · warm | Hygiene |
| INFO | — | Context or "all good" |

## Voice
**Playful in the frame, plain in the advice.** People reading a finding may be worried, so the help must be clear.

| Where | Voice | Examples |
|---|---|---|
| Page prompts (mono, above each page title) | Fake shell commands | `~ $ sniff --cookies --sessions`, `~ $ sudo rummage --whole-machine` |
| Mood line (Overview) | Cheeky, short | "Not cooked. Run the checks weekly to keep it that way." / "Something's burning. Start with the HIGH items below." |
| Buttons and states | Light touch, meaning still obvious | "Sniff it out · quick checks", "Waking the raccoon…", "Sniffing…", "Not sniffed yet", "Not cooked ✓" |
| Finding titles, details, "What to do", Playbook, USAGE | **Plain** | "Chrome — Default: 12 password(s) saved in the browser" |

- **Do:** short sentences, "you", raccoon verbs (*sniff, rummage, dig*), kitchen words (*cooked, burning, toasty*) in the frame.
- **Don't:** jokes in instructions, fear-mongering, insults, profanity, slang that hides the meaning.

## Changing the artwork
The mascot, icon and logos are drawn in code, in [`build.py`](build.py). Edit the shapes or colours there, never the SVG files, then run:

```bash
python3 brand/build.py              # mascot moods + icon (standard library only)
pip install fonttools brotli        # once, in any venv; only for the next line
python3 brand/build.py --logos      # also the outlined logos and wordmarks
```

`tests/test_brand.py` fails if the committed SVGs don't match `build.py`.
