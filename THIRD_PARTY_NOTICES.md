# Third-Party Notices

TeachingHub core software is licensed under the **MIT License** ([LICENSE](LICENSE)).

The demonstration projection decks inside `examples/demo-workspace/` embed static, pre-rendered mathematical typography CSS and WOFF2 font faces from the open-source components below so `teachinghub serve --demo` runs 100% offline with zero external network requests. Both source distributions and built Python wheels (`teachinghub-*.whl`, under `*.dist-info/licenses/`) include this notice file together with the complete applicable license texts (`LICENSE`, `THIRD_PARTY_NOTICES.md`, and `LICENSES/OFL-1.1.txt`).

---

## 1. KaTeX (v0.18.4 — Static CSS & Pre-Rendered Math Markup)

- **Scope**: Static KaTeX CSS rules and pre-rendered HTML math markup embedded in:
  - `examples/demo-workspace/courses/Calculus_I/projection/L01_limits/deck.html`
  - `examples/demo-workspace/courses/Physics_I/projection/L01_kinematics/deck.html`
  (Zero runtime JavaScript is bundled in `static_only` demo decks.)
- **Project**: https://katex.org/
- **License**: MIT License

### Full KaTeX License Text (MIT)

```text
The MIT License (MIT)

Copyright (c) 2013-2020 Khan Academy and other contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF THE USE OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
IN THE SOFTWARE.
```

---

## 2. KaTeX Fonts (Embedded WOFF2 Faces)

- **Scope**: 11 unmodified KaTeX WOFF2 font faces (7 font families) embedded as `data:font/woff2;base64,...` inside both:
  - `examples/demo-workspace/courses/Calculus_I/projection/L01_limits/deck.html`
  - `examples/demo-workspace/courses/Physics_I/projection/L01_kinematics/deck.html`
- **License**: SIL Open Font License, Version 1.1 (`OFL-1.1`; standalone copy at [LICENSES/OFL-1.1.txt](LICENSES/OFL-1.1.txt) and verbatim below)

### Embedded Font Copyright & Reserved Font Name Inventory

Verified directly from the OpenType `name` tables (Name IDs `0`, `1`, `2`, `4`, `13`, `14`) of every embedded WOFF2 face:

| Font Family | Embedded Faces | Embedded Copyright Notice | Reserved Font Name |
|---|---|---|---|
| `KaTeX_AMS` | `KaTeX_AMS-Regular` (400 normal) | `Copyright (c) 2009-2010, Design Science, Inc. (<www.mathjax.org>)`<br>`Copyright (c) 2014-2018 Khan Academy (<www.khanacademy.org>)` | `KaTeX_AMS` |
| `KaTeX_Main` | `KaTeX_Main-Regular` (400 normal), `KaTeX_Main-Italic` (400 italic), `KaTeX_Main-Bold` (700 normal), `KaTeX_Main-BoldItalic` (700 italic) | `Copyright (c) 2009-2010, Design Science, Inc. (<www.mathjax.org>)`<br>`Copyright (c) 2014-2018 Khan Academy (<www.khanacademy.org>)` | `KaTeX_Main` |
| `KaTeX_Math` | `KaTeX_Math-Italic` (400 italic), `KaTeX_Math-BoldItalic` (700 italic) | `Copyright (c) 2009-2010, Design Science, Inc. (<www.mathjax.org>)`<br>`Copyright (c) 2014-2018 Khan Academy (<www.khanacademy.org>)` | `KaTeX_Math` |
| `KaTeX_Size1` | `KaTeX_Size1-Regular` (400 normal) | `Copyright (c) 2009-2010, Design Science, Inc. (<www.mathjax.org>)`<br>`Copyright (c) 2014-2018 Khan Academy (<www.khanacademy.org>)` | `KaTeX_Size1` |
| `KaTeX_Size2` | `KaTeX_Size2-Regular` (400 normal) | `Copyright (c) 2009-2010, Design Science, Inc. (<www.mathjax.org>)`<br>`Copyright (c) 2014-2018 Khan Academy (<www.khanacademy.org>)` | `KaTeX_Size2` |
| `KaTeX_Size3` | `KaTeX_Size3-Regular` (400 normal) | `Copyright (c) 2009-2010, Design Science, Inc. (<www.mathjax.org>)`<br>`Copyright (c) 2014-2018 Khan Academy (<www.khanacademy.org>)` | `KaTeX_Size3` |
| `KaTeX_Size4` | `KaTeX_Size4-Regular` (400 normal) | `Copyright (c) 2009-2010, Design Science, Inc. (<www.mathjax.org>)`<br>`Copyright (c) 2014-2018 Khan Academy (<www.khanacademy.org>)` | `KaTeX_Size4` |

### Full SIL Open Font License, Version 1.1 Text

```text
Copyright (c) 2009-2010, Design Science, Inc. (<www.mathjax.org>)
Copyright (c) 2014-2018 Khan Academy (<www.khanacademy.org>),
with Reserved Font Names KaTeX_AMS, KaTeX_Main, KaTeX_Math,
KaTeX_Size1, KaTeX_Size2, KaTeX_Size3, and KaTeX_Size4.

This Font Software is licensed under the SIL Open Font License, Version 1.1.
This license is copied below, and is also available with a FAQ at:
https://openfontlicense.org


-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical writer
or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except as required to acknowledge the contribution(s) of
the Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.
```

---

## 3. Optional Unbundled Dependencies

Optional PDF text extraction backends (`pypdf` — BSD-3-Clause; `pdfminer.six` — MIT) are **not bundled** in TeachingHub distributions and are installed only when explicitly requested by the user via `pip install ".[pdf]"` or `pip install ".[pdf-alt]"`.
