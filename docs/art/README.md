# README images

Each image in `docs/` is one of these pages, captured by a headless browser at 880 CSS px wide and 2x scale. 880 px is the width GitHub gives a README, so the text stays readable.

| Page | Image |
| :-- | :-- |
| `hero.html` | `docs/hero.png`, the banner |
| `hero-demo.html` | the banner of [parda-demo](https://github.com/Kshitiz1403/parda-demo) |
| `before-after.html` | `docs/before-after-light.png` and `docs/before-after-dark.png` |
| `compare.html` | `docs/compare-light.png` and `docs/compare-dark.png` |

The banners use `base.css` and system fonts. The other two pages load Inter and JetBrains Mono from Google Fonts, so wait a few seconds for the fonts before capturing. They follow `prefers-color-scheme`: capture each once in light mode and once in dark mode, with a transparent background, at 336 px (before-after) and 456 px (compare) high.

The lines in `before-after.html` come from a run of the demo, and the numbers in `compare.html` from [bench/README.md](../../bench/README.md). Update them together.
