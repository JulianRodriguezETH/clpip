# clpip

<img src="assets/pip.png" alt="Pip, la mascota de clpip" width="140" align="right">

Batería de pruebas **negativas** para verificadores de JWT. Le das tu clave
pública (o JWKS) y un token válido de ejemplo; clpip genera tokens que tu código
**debe rechazar** y comprueba que lo hace. Si alguno se cuela, el proceso sale
con código 1 y tu pipeline de CI falla.

No es un decodificador ni un atacante de endpoints ajenos: corre contra **tu
propio verificador** para encontrar bugs antes de que lleguen a producción. Los
CVE de confusión de algoritmo de 2026 (PyJWT, libjwt y varios frameworks) son
exactamente la clase de fallo que detecta.

clpip tiene dos caras: la **batería de pruebas** (abajo), que se usa en CI, y los
**honeytokens** (sección *Honeytokens*), una capa de detección que corre a diario
en producción.

> Estado: **funcional**. Interfaz y motor completos, las ocho baterías y los tres
> modos (corpus, comando, HTTP) operativos.

## Instalación

```bash
pip install -e .
```

## Uso

```bash
# Listar las baterías disponibles
clpip attacks

# Generar el corpus (sirve para cualquier lenguaje)
clpip generate --sample @token.txt --pubkey public.pem -o corpus.json

# Correr contra tu verificador: un comando que lee el token de stdin
# y sale 0 si lo ACEPTA, distinto de 0 si lo rechaza
clpip run --sample @token.txt --pubkey public.pem --privkey private.pem -- python3 mi_verificador.py
```

`--sample` admite el token directo o `@archivo`. `--pubkey` hace falta para la
confusión de algoritmo. Las baterías de claims (`timing`, `audience`,
`claim_types`) necesitan **firmar** tokens válidos: dale `--privkey` (RS256) o
`--secret` (HS256) de tu emisor; sin eso, esas baterías se omiten solas.
`--only timing,audience` limita las baterías.

## Modos

| Modo | Comando | Para qué |
|------|---------|----------|
| Corpus | `generate` | Exporta los tokens a JSON; úsalos como fixtures en cualquier test |
| Comando | `run -- CMD` | Ejecuta tu verificador por cada token (código de salida = veredicto) |
| HTTP | `http --url` | Dispara contra un endpoint **propio**; un 401/403 es correcto, un 2xx es hallazgo |

### Modo HTTP

```bash
clpip http --sample @token.txt --pubkey public.pem --privkey private.pem \
           --url http://127.0.0.1:8080/perfil
```

Por seguridad, `http` solo acepta hosts tuyos (loopback o red privada) o dominios
de prueba (`*.example`, `*.test`, `*.local`). Para cualquier otro host exige
`--i-own-this`, como confirmación de que el endpoint es tuyo. Ajusta la cabecera
con `--header`, el prefijo con `--prefix` (por defecto `Bearer `) y los códigos de
rechazo válidos con `--reject` (por defecto `401,403`).

> Úsalo solo contra sistemas tuyos o con permiso explícito por escrito.

## Baterías

| Categoría | Qué prueba | Firmante |
|-----------|-----------|:-:|
| `alg_none` | `none` en variantes de mayúsculas, firma vacía o basura | — |
| `alg_confusion` | clave pública RS usada como secreto HMAC (varios encodings) | — |
| `empty_key` | HMAC firmado con clave de longitud cero | — |
| `unknown_alg` | valores de `alg` inventados o malformados | — |
| `claim_types` | `exp`/`nbf` con tipo JSON erróneo (CVE-2026-25537) | sí |
| `timing` | expirado, `nbf` futuro, sin `exp`, `iat` futuro | sí |
| `audience` | `aud`/`iss` ausente o de otro servicio | sí |
| `header_inject` | `kid` con rutas/SQL, clave del atacante en `jwk`/`jku`/`x5u` | — |

## Ejemplo en CI (GitHub Actions)

```yaml
- run: pip install -e .
- run: clpip run --sample @token.txt --pubkey public.pem -- python3 mi_verificador.py
```

## Honeytokens (detección diaria)

La batería es prevención en CI. Los honeytokens son **detección en producción**:
tokens señuelo con pinta de credencial valiosa, firmados con una **clave trampa**
aparte, que plantas donde husmearía un atacante (repos, logs, `.env`,
`localStorage`). Ningún usuario legítimo los tiene, así que si alguien presenta
uno a tu API, es una señal de intrusión.

Un honeytoken **nunca concede acceso**: no valida contra tu clave real. Solo sirve
de alarma, y te dice que alguien encontró y usó algo que no debía.

```bash
# 1. Genera una clave trampa y guárdala como secreto (nunca en el código)
clpip honey keygen                    # -> 1440ddf5...  (CLPIP_TRAP_KEY)

# 2. Fabrica señuelos y plántalos (repos viejos, logs, un .env de pega...)
clpip honey mint --trap-key "$CLPIP_TRAP_KEY" --count 3 \
  --claims '{"role":"admin","sub":"backup-svc"}' -o honeytokens.json

# 3. En producción, revisa cada token entrante (sale 1 si es un señuelo)
clpip honey check --trap-key "$CLPIP_TRAP_KEY" --sample @token_recibido.txt
```

Para integrarlo en una app, llama a `is_honeytoken(token, trap_key)` en cada
petición y dispara tu alerta si devuelve un id. Hay un ejemplo con Flask en
`examples/honey_middleware.py` (necesita `flask`, que no es dependencia de clpip).

`check` acepta varias claves separadas por coma para **rotar** la clave trampa sin
dejar ciegos los señuelos plantados con la anterior:
`--trap-key "$NUEVA,$VIEJA"`.

## Inspección de higiene

Audita el contenido de un token real (de tus logs, por ejemplo). No verifica la
firma: decodifica y revisa malas prácticas que causan incidentes.

```bash
clpip inspect --sample @token.txt --max-lifetime-hours 24
```

Avisa de: `alg=none`, falta de `exp`/`aud`/`iss`, vida útil excesiva, correos o
números largos (cédula, teléfono, cuenta) y claims con nombres sensibles
(`password`, `cedula`, `card`...). Sale con código 1 si hay algo de nivel **alto**,
para poder usarlo en una auditoría automática.

## Servidor MCP (usar clpip desde una IA)

clpip puede correr como servidor MCP para que un modelo de IA use sus operaciones
directamente:

```bash
clpip mcp        # arranca el servidor por stdio
```

Ya existen MCP de JWT para decodificar (jwt-forge-mcp, jwt-ai-mcp…) y para atacar
o auditar (jwt-hack, JWT Auditor). Lo que ninguno expone, y es el valor propio de
clpip como MCP, es la **detección defensiva**:

- `clpip_inspect` — audita la higiene del payload (datos personales, vida útil, `aud`/`exp`).
- `clpip_honey_check` — ¿este token es un honeytoken nuestro? (señal de intrusión).
- `clpip_honey_mint` — fabrica honeytokens señuelo.

Y además, lo que sí comparte con los demás: `clpip_decode` y
`clpip_generate_corpus`. No necesita dependencias extra: JSON-RPC por stdio.

Para conectarlo en un cliente MCP (formato tipo `mcp.json`):

```json
{
  "mcpServers": {
    "clpip": { "command": "clpip", "args": ["mcp"] }
  }
}
```

## Añadir una batería

1. Crea `src/clpip/attacks/mi_ataque.py` con una función decorada con
   `@register("mi_ataque")` que reciba un `Context` y devuelva una lista de `Case`.
2. Impórtalo en `src/clpip/attacks/__init__.py`.

## Publicar

```bash
pip install build twine
python -m build                 # genera dist/*.whl y dist/*.tar.gz
twine upload dist/*             # sube a PyPI (necesita cuenta y token)
```

El paquete trae licencia **MIT** por defecto, pensando en que una herramienta de
seguridad gana confianza siendo abierta. Si prefieres mantenerlo privado (como el
resto de tus proyectos), basta con no subirlo a PyPI ni hacer público el repo; la
licencia que incluyas es decisión tuya. El nombre `clpip` está libre en PyPI.

### Subirlo a GitHub

Desde la carpeta del proyecto, en tu máquina:

```bash
git init
git add .
git commit -m "clpip 0.1.0"
git branch -M main
git remote add origin https://github.com/JulianRodriguezETH/clpip.git
git push -u origin main
```

Crea antes el repo vacío `clpip` en tu cuenta. Si lo quieres privado, márcalo así
al crearlo. El workflow de `.github/workflows/` correrá solo en cada push.

## Aviso

Úsalo solo contra sistemas tuyos o con permiso explícito.
