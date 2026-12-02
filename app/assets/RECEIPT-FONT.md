# [F004][S002] Receipt font

`NotoSansTC.ttf` is Noto Sans TC instantiated at regular weight (400) from
https://github.com/google/fonts/tree/main/ofl/notosanstc.
It is distributed under the SIL Open Font License in `NotoSansTC-OFL.txt`.
ReportLab embeds only the glyphs used by each receipt; no runtime download is needed.

Reproduce the static font from the upstream `NotoSansTC[wght].ttf` using FontTools:

```sh
fonttools varLib.instancer 'NotoSansTC[wght].ttf' wght=400 --output NotoSansTC.ttf
```
