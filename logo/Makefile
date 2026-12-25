.PHONY: all
all: github_banner_dark.png github_banner_light.png github_preview_dark.png github_preview_light.png

# Rasterization requires URW Gothic Book
github_preview_%.png.tmp: canvas := --zoom 2 --page-width 1280 --page-height 640 --left=-250 --top 37

github_%_dark.png.tmp: logo.svg Makefile
	rsvg-convert $(canvas) -o $@ $<

github_%_light.png.tmp: logo.svg Makefile
	echo 'rect { fill: #faf8f1; } text { fill: #242424; }' | rsvg-convert --stylesheet /dev/stdin $(canvas) -o $@ $<

%.png: %.png.tmp
	oxipng -omax -a -Z -s --out $@ $<

.PHONY: clean
clean:
	rm -f github_banner* github_preview* *.tmp
