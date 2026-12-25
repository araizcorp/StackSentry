# StackSentry

![Category](https://img.shields.io/badge/RECON-STACKSENTRY-red?style=for-the-badge) ![Python](https://img.shields.io/badge/PYTHON-3.9%2B-green?style=for-the-badge&logo=python&logoColor=white) ![Author](https://img.shields.io/badge/AUTHOR-PEDRO%20ARAIZ%20(ARAIZCORP)-1f2937?style=for-the-badge) [![Stars](https://img.shields.io/github/stars/araizcorp/StackSentry?style=for-the-badge&color=gold)](https://github.com/araizcorp/StackSentry/stargazers)


```text
     _              _      _____             S T A C K S E N T R Y
    / \   _ __ __ _(_)____/ ____|___  _ __ _ __
   / _ \ | '__/ _` | |_  / |   / _ \| '__| '_ \
  / ___ \| | | (_| | |/ /| |__| (_) | |  | |_) |
 /_/   \_\_|  \__,_|_/___|\_____\___/|_|  | .__/
                                            |_|
        Evidence-driven reconnaissance · AraizCorp Security Research
```

**StackSentry** es una herramienta de reconocimiento web para Kali Linux que identifica
tecnologías, conserva la evidencia exacta de cada detección y correlaciona versiones observadas con
vulnerabilidades conocidas sin convertir cualquier banner en una falsa alerta crítica.

> Detectar una tecnología no demuestra que sea vulnerable. Detectar una versión dentro de un rango
> afectado tampoco demuestra que la vulnerabilidad sea explotable en la configuración analizada.

> **StackSentry es el módulo público de reconocimiento de [RedHarpoon](https://github.com/araizcorp)**,
> la mega-herramienta de AraizCorp Security Research para operaciones de seguridad ofensiva.
> RedHarpoon **no está disponible al público**: StackSentry comparte su filosofía de
> evidencia verificable y se publica como herramienta independiente y gratuita.


## Por qué StackSentry

Las herramientas clásicas de fingerprinting contestan principalmente: _«¿qué parece estar
ejecutando este sitio?»_. StackSentry añade otras preguntas necesarias para una auditoría:

- ¿Qué evidencia produjo la detección?
- ¿Qué confianza merece y por qué?
- ¿Se observó una versión exacta?
- ¿La versión entra realmente en el rango afectado?
- ¿Puede haber parches retroportados por la distribución?
- ¿Qué controles defensivos son visibles desde el exterior?
- ¿Qué debe verificarse manualmente antes de informar una vulnerabilidad?

## Características

- Motor HTTP asíncrono basado en `httpx`.
- Seguimiento limitado de redirecciones y medición de respuesta.
- Catálogo inicial de 63 tecnologías (incluidas firmas cloud para AWS, Azure y GCP).
- Firmas YAML legibles y ampliables.
- Detección mediante cabeceras, cookies, HTML, scripts y URL final.
- Extracción de versiones mediante expresiones regulares.
- Evidencia y peso individual por coincidencia.
- Confianza `LOW`, `MEDIUM` y `HIGH`.
- Correlación conservadora con reglas locales de CVE.
- Observaciones del sitio: título, autor, correos e IP.
- Revisión de CSP, HSTS, protección MIME, políticas del navegador, banners y cookies.
- Salida Rich para terminal y exportación JSON/HTML.
- Escaneo concurrente de listas de objetivos.
- Modo pasivo predeterminado.

## Tecnologías incluidas

| Grupo | Tecnologías |
|---|---|
| Servidores y proxy | Apache, nginx, Microsoft IIS, OpenResty, LiteSpeed, Caddy, HAProxy, Varnish |
| CDN y WAF | Cloudflare, AWS CloudFront, Google Hosted Libraries |
| Backend | PHP, ASP.NET, Node.js, Express, Laravel, Django, Ruby on Rails |
| CMS y comercio | WordPress, Drupal, Joomla, Ghost, Magento, Shopify, WooCommerce |
| Frontend | jQuery, Bootstrap, React, Vue.js, AngularJS, Modernizr, Tailwind CSS, Font Awesome |
| Operación | GitLab, Jenkins, Grafana, Kibana, Prometheus |
| API y analítica | Swagger UI, OpenAPI, Google Analytics, Matomo |
| Nube (AWS/Azure/GCP) | Amazon S3, AWS CloudFront, AWS ALB/ELB, AWS API Gateway, AWS WAF, Azure App Service, Azure Front Door, Azure CDN, Azure Application Gateway, Azure Blob Storage, Azure API Management, Google Cloud Load Balancer, Google Cloud Storage, Google App Engine, Google Cloud CDN, Firebase Hosting, Google Cloud Run |

El objetivo no es inflar el número de firmas, sino mantener reglas verificables con baja tasa de
falsos positivos.

## Instalación en Kali Linux

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip
git clone <repository-url> StackSentry
cd StackSentry
chmod +x install.sh
./install.sh
```

El instalador crea un entorno aislado en `~/.local/share/stacksentry/venv` y enlaza el ejecutable en
`~/.local/bin/stacksentry`. No utiliza `sudo pip` ni modifica el Python administrado por Kali.

Si el comando no aparece en el `PATH`, añade a `~/.zshrc`:

```bash
export PATH="$HOME/.local/bin:$PATH"
source ~/.zshrc
```

### Instalación para desarrollo

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
make test
```

## Uso

```bash
# Escaneo básico
stacksentry scan https://example.com

# Mostrar la evidencia exacta
stacksentry scan https://example.com --evidence

# Exportar resultados
stacksentry scan https://example.com --json result.json --html report.html

# Escanear una lista
stacksentry scan targets.txt --concurrency 10

# Ocultar el banner
stacksentry scan https://example.com --no-banner

# Ver firmas instaladas
stacksentry signatures

# Actualizar la base de datos local de vulnerabilidades (NVD + OSV + CISA KEV)
stacksentry update-cves
# Con API key de NVD (recomendado, mayor rate limit): NVD_API_KEY=... stacksentry update-cves
# Fuentes puntuales: stacksentry update-cves --skip-nvd --skip-osv
```

Ejemplo de `targets.txt`:

```text
https://app.example.com
https://portal.example.com
http://10.10.10.10
```

## Ejemplo de resultado

```text
Technology              Version  Confidence  Evidence
Apache HTTP Server      2.4.41   HIGH        2
Bootstrap               3.0.0    HIGH        2
jQuery                  1.10.2   HIGH        2
Ubuntu Linux            unknown  MEDIUM      1
PHP                     unknown  LOW         1

Potential exposures
CONFIRMED  MEDIUM  CVE-2020-11022  jQuery
Observed version 1.10.2 satisfies <3.5.0.
```

Con `--evidence`, StackSentry añade el origen, clave, peso y contenido observado para cada
coincidencia.

## Base de datos de vulnerabilidades

StackSentry es **offline-first**: el escaneo nunca sale a internet. La correlación CVE
se resuelve siempre contra una base local, que existe en dos niveles:

1. **JSON empaquetado** (`src/stacksentry/data/vulnerabilities.json`) — reglas mínimas
   revisadas a mano. Es el fallback cuando la caché aún no existe.
2. **Caché SQLite** (`stacksentry update-cves`) — la base actualizada que se usa en
   cuanto existe. Se consulta en cada escaneo sin red.

### Cómo se actualiza

```bash
stacksentry update-cves                       # las tres fuentes
NVD_API_KEY=xxx stacksentry update-cves       # NVD con API key (más rápido)
stacksentry update-cves --skip-nvd            # solo OSV + KEV
```

| Fuente | Qué aporta |
|---|---|
| **NVD** (API 2.0) | Cobertura amplia por tecnología. Sin rango de versión normalizado → el hallazgo se marca `NEEDS_VERSION` (conservador). |
| **OSV** | Rangos de versión limpios (`introduced`/`fixed`) convertidos a sintaxis PEP 440 → permiten estado `CONFIRMED`. |
| **CISA KEV** | Catálogo de vulnerabilidades **explotadas activamente**; marca con `[KEV]` las entradas coincidentes. |

La caché se guarda en `~/.local/share/stacksentry/vulns.sqlite3` (Linux) o
`%APPDATA%\stacksentry\vulns.sqlite3` (Windows); se puede reubicar con la variable de
entorno `STACKSENTRY_CACHE`. Para saber qué base está usando un escaneo: la razón de
cada hallazgo indica su origen (`sqlite-cache` o `bundled-json`).

> Importante: `update-cves` es **el único comando que usa red**. Los escaneos
> funcionan igual en laboratorios aislados (HTB, red interna sin salida) antes y
> después de actualizar.

## Semántica de resultados

### Confianza de detección

| Nivel | Significado |
|---|---|
| `HIGH` | Varias evidencias compatibles o una combinación de señales fuertes. |
| `MEDIUM` | Evidencia razonable, pero insuficiente para máxima certeza. |
| `LOW` | Pista débil que requiere verificación adicional. |

### Estado de exposición

| Estado | Significado |
|---|---|
| `CONFIRMED` | La versión observada entra en el rango afectado. No confirma explotabilidad. |
| `PROBABLE` | Coincidencia relevante cuya versión o contexto no puede normalizarse completamente. |
| `INFORMATIONAL` | Nota por tecnología cuando no se observó versión: «N CVEs conocidas, ninguna evaluable». Una CVE sin versión verificable **no aparece como fila**: sería ruido, no un hallazgo. |
| `NEEDS_VERSION` | Reservado. El motor actual no lo emite: prefiere el resumen `INFORMATIONAL` antes que listar CVEs no verificables una a una. |

Una cabecera ausente o un banner detallado se presenta como señal de endurecimiento. StackSentry no
convierte automáticamente una cabecera ausente en una vulnerabilidad.

## Evidencia antes que suposiciones

```text
Technology: jQuery
Source: scripts
Observed: https://ajax.googleapis.com/ajax/libs/jquery/1.10.2/jquery.min.js
Version: 1.10.2
Pattern: (?:jquery[/.-])(?P<version>[0-9]+\.[0-9]+(?:\.[0-9]+)?)
Weight: 70
```

Esto permite revisar falsos positivos, justificar un hallazgo y mejorar una firma sin depender de
una conclusión opaca.

## Capturas

Escaneo real contra un objetivo de laboratorio (`stacksentry scan http://10.130.150.73 --evidence`):

**Detección de tecnologías — versión en cian, confianza coloreada y resumen de evidencias:**

![Detección de tecnologías](docs/images/scan-output.png)

**Trazabilidad de evidencia y observaciones del sitio — cada coincidencia muestra su origen, clave, peso y contenido observado:**

![Trazabilidad de evidencia](docs/images/evidence-trail.png)

**Postura de seguridad y correlación honesta — cabeceras duras ausentes como señal, y CVEs no verificables resumidas por tecnología en vez de listadas una a una:**

![Postura de seguridad](docs/images/security-posture.png)

**Correlación con CVE cuando la versión observada entra en el rango afectado (`CONFIRMED`):**

![Exposiciones potenciales](docs/images/potential-exposures.png)

## Firmas YAML

Las firmas se encuentran en `src/stacksentry/data/signatures/`.

```yaml
signatures:
  - name: Example Framework
    category: Web framework
    rules:
      - source: headers
        key: x-powered-by
        pattern: 'Example/(?P<version>[0-9.]+)'
        weight: 75
      - source: cookies
        key: example_session
        pattern: '.+'
        weight: 35
```

Fuentes admitidas: `headers`, `cookies`, `html`, `scripts` y `url`. El grupo nombrado `version`
extrae la versión. Una cadena genérica no debería recibir un peso alto.

## Arquitectura

```text
URL o targets.txt
       │
       ▼
 Motor HTTP asíncrono
       ├── respuesta, redirecciones y TLS
       ├── cabeceras y cookies
       └── HTML, scripts y metadatos
       │
       ▼
 Motor de firmas YAML
       ├── tecnología y versión
       ├── evidencia y puntuación
       └── confianza
       │
       ▼
 Correlación local de vulnerabilidades
       ├── rango de versión
       ├── estado de exposición
       └── razonamiento
       │
       ▼
 Terminal · JSON · HTML
```

## Estructura

```text
StackSentry/
├── docs/KALI.md
├── src/stacksentry/
│   ├── data/signatures/
│   ├── templates/
│   ├── cli.py
│   ├── cve_db.py
│   ├── models.py
│   ├── reporting.py
│   ├── scanner.py
│   ├── signatures.py
│   └── vulnerabilities.py
├── tests/
├── install.sh
├── Makefile
└── pyproject.toml
```

## Desarrollo

```bash
make dev
make test
make lint
```

Las nuevas firmas deberían incluir una muestra reproducible, una prueba positiva, un caso negativo y
una fuente verificable para cualquier regla de vulnerabilidad.

## Limitaciones actuales

- El catálogo todavía es pequeño frente a proyectos con años de firmas acumuladas.
- La correlación CVE utiliza la caché SQLite descargada por `update-cves`; hasta la
  primera actualización solo hay reglas manuales mínimas.
- Todavía no se calculan hashes de favicon ni se realizan consultas DNS especializadas.
- El modo activo está reservado para sondas seguras futuras.
- Los parches retroportados pueden hacer que un banner parezca afectado cuando el paquete está corregido.

## Roadmap

- [x] Caché SQLite para NVD, CISA KEV y OSV.
- [x] Comando `stacksentry update-cves` (offline-first: la red solo actualiza, nunca escanea).
- [ ] Comparación `stacksentry diff before.json after.json`.
- [ ] Hashes de favicon, DNS, TLS y respuestas de error.
- [ ] Exportación CSV y SARIF.
- [ ] Reglas para paquetes Debian/Ubuntu y parches retroportados.
- [ ] Plugins verificables de investigación de AraizCorp.
- [ ] Laboratorios reproducibles para validar firmas.
- [ ] Paquete `.deb` y binario autocontenido para Kali.

## Uso responsable

Utiliza StackSentry únicamente sobre sistemas propios, laboratorios o activos para los que dispongas
de autorización explícita. StackSentry no ejecuta exploits y no debe utilizarse como única prueba
para afirmar que un objetivo es vulnerable o seguro.

## Licencia

Copyright © AraizCorp Security Research. Todos los derechos reservados durante la fase inicial de
desarrollo. Antes de publicar o distribuir el proyecto debe elegirse una licencia formal.

---

Part of [RedHarpoon](https://github.com/araizcorp) by AraizCorp Security Research — the private
offensive-security mega-tool. Did StackSentry work for you? Star the repo:
https://github.com/araizcorp


---

> ⭐ **If StackSentry helped your workflow, please leave a Star on [StackSentry](https://github.com/araizcorp/StackSentry)!**
