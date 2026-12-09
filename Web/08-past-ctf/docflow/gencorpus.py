import os
os.makedirs("/cor",exist_ok=True)
S={}
S["tables"]='<table border=1><caption>c</caption><colgroup><col><col span=2></colgroup><thead><tr><th>a<th colspan=2>b</thead><tbody><tr><td rowspan=2>1<td>2<td>3<tr><td>4<td>5</tbody><tfoot><tr><td colspan=3>f</tfoot></table>'
S["forms"]='<form><fieldset><legend>L</legend><label>x<input type=text value=v></label><input type=checkbox checked><select multiple><option>a<option selected>b</select><textarea rows=2>t</textarea><button type=submit>go</button></fieldset></form>'
S["lists"]='<ol start=3 type=I><li value=7>a<li>b</ol><ul><li>x<ol><li>y</ol></ul><dl><dt>t<dd>d</dl>'
S["counters"]='<style>@counter-style c{system:additive;additive-symbols:5 V,1 I;range:1 100;pad:4 "0"}li{list-style:c}p::before{content:counter(n) "." counters(n,"-")}</style><ol style="counter-reset:n 47"><li>a<li>b</ol>'
S["gradients"]='<style>.a{background:linear-gradient(45deg,red,blue 30%,#0f0)}.b{background:radial-gradient(circle,red,blue)}.c{background:conic-gradient(red,blue)}</style><div class=a>x</div><div class=b>y</div><div class=c>z</div>'
S["transforms"]='<style>.t{transform:matrix(1,.2,.3,1,4,5) rotate(30deg) scale(2) skew(10deg) translate(3px)}</style><div class=t>t</div>'
S["svgpath"]='<svg viewBox="0 0 50 50" width=50 height=50><path d="M5,5 L10,10 H20 V30 C1,2 3,4 5,6 S7,8 9,10 Q1,1 2,2 T3,3 A5,5 0 1 0 8,8 Z"/></svg>'
S["svggrad"]='<svg width=40 height=40><defs><linearGradient id=g x1=0 y1=0 x2=1 y2=1><stop offset=0 stop-color=red/><stop offset=.5 stop-color=lime/><stop offset=1 stop-color=blue/></linearGradient><radialGradient id=r><stop offset=0 stop-color=white/><stop offset=1 stop-color=black/></radialGradient><pattern id=p width=8 height=8 patternUnits=userSpaceOnUse><circle cx=4 cy=4 r=3/></pattern><filter id=f><feGaussianBlur stdDeviation=2/></filter></defs><rect width=20 height=20 fill=url(#g)/><circle cx=25 cy=25 r=10 fill=url(#r) filter=url(#f)/><rect x=5 y=5 width=30 height=30 fill=url(#p)/></svg>'
S["svgtext"]='<svg width=100 height=40><text x=0 y=20 rotate="5 10 15 20" textLength=90 lengthAdjust=spacingAndGlyphs>Hello<tspan dx=2 dy=-3 fill=red>W</tspan></text><textPath href="#pp">path text</textPath><defs><path id=pp d="M0,30 L100,30"/></defs></svg>'
S["svguse"]='<svg width=40 height=40><defs><g id=s><rect width=10 height=10/></g></defs><use href="#s" x=5 y=5/><use href="#s" x=20 y=20 transform="scale(1.5)"/></svg>'
S["fonts"]='<style>@font-face{font-family:z;src:url(http://127.0.0.1:9000/s.gif) format("truetype")}b{font-family:z;font-variant:small-caps;font-feature-settings:"liga" 1}</style><b>text</b>'
S["writing"]='<style>.v{writing-mode:vertical-rl;text-orientation:upright}.b{direction:rtl;unicode-bidi:bidi-override}</style><div class=v>vertical</div><div class=b>rtl text مرحبا</div>'
S["columns"]='<style>.m{columns:3;column-gap:1px;column-rule:1px solid;column-span:all}</style><div class=m>aaa bbb ccc ddd eee fff ggg</div>'
S["float"]='<style>.f{float:left;width:20px;shape-outside:circle()}.c{clear:both}</style><div class=f>f</div><p>wrap text around</p><div class=c>c</div>'
S["position"]='<style>.r{position:relative;top:2px}.a{position:absolute;left:1px}.k{position:fixed}</style><div class=r><span class=a>a</span></div>'
S["ruby"]='<ruby>漢<rp>(</rp><rt>kan</rt><rp>)</rp>字<rt>ji</rt></ruby>'
S["math"]='<math><mrow><munderover><mo>&sum;</mo><mn>0</mn><mn>9</mn></munderover><mfrac><mrow><msup><mi>x</mi><mn>2</mn></msup></mrow><msqrt><mn>2</mn></msqrt></mfrac></mrow></math>'
S["details"]='<details open><summary>s</summary>body</details><progress value=.4 max=1></progress><meter value=.6></meter>'
S["nest"]='<a><b><i><u><s><em><strong><code><a><b>deep</b></a></code></strong></em></s></u></i></b></a>'
S["qr"]='<style>b::before{content:qrcode("https://example.com/very/long/path?query=1&x=2#frag",#123456)}</style><b>q</b>'
S["bgimg"]='<style>.i{background:url(http://127.0.0.1:9000/s.gif) repeat;background-size:cover}li::marker{content:"*"}</style><div class=i>bg</div>'
S["page"]='<style>@page{size:A5;margin:1cm}@page:first{margin-top:2cm}.pb{break-before:page}</style><div>p1</div><div class=pb>p2</div>'
for k,v in S.items():
    open("/cor/%s.html"%k,"w").write("<!doctype html><html><head></head><body>%s</body></html>"%v)
print("wrote",len(S),"seeds")
