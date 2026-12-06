# Aprendizaje y arquitectura

## 1. Un conector por fuente

Las fuentes no hablan el mismo idioma: Spamhaus publica un JSON por línea con redes CIDR,
OpenPhish publica una URL por línea y PhishTank publica un JSON comprimido. Un conector es
la ficha que traduce cada formato: identifica la fuente, su URL, su TTL, el parser y su
nivel de confianza.

El cliente HTTP descarga los bytes; el parser del conector los transforma en un índice
común de IP, redes, dominios y URL. Dos conectores pueden compartir parser si publican el
mismo formato. CISA KEV usa el mismo mecanismo de descarga y caché, pero devuelve un
conjunto de identificadores CVE, no de indicadores. NVD usa otra ruta porque su API recibe
una fecha inicial, una final y paginación.

La ventaja: al cambiar un proveedor, normalmente solo cambia su conector y sus pruebas.
Las reglas de coincidencia, los comandos y los formatos de salida no necesitan conocer
el formato que publicó ese proveedor.

## 2. Qué guarda la caché y cuándo vence

El TTL es cuánto tiempo consideramos vigente una copia. Cada fuente tiene un archivo
`raw` con los bytes descargados y un `meta.json` con la hora de la última comprobación
y, si el servidor los ofrece, `ETag` o `Last-Modified`.

1. **Sin copia:** `update` descarga, valida el contenido y guarda la respuesta.
2. **Copia vigente:** se reutiliza sin pedir el feed otra vez.
3. **Copia vencida:** el cliente envía el ETag o la fecha si los conoce. Con una respuesta
   HTTP 304 los bytes quedan iguales y se renueva la hora; con una respuesta 200 válida,
   se guarda una copia nueva.
4. **Error:** se conserva la última copia usable. Aparece como vencida o, si no hay una
   copia legible, como no disponible. Cada fuente tiene su propio estado.

Por ejemplo, si CERT.pl se actualizó a las 10:00, su TTL de una hora evita otra descarga
a las 10:15. Después de las 11:00, el próximo `update` intenta revalidar. `check` no
descarga nada: solo lee la caché, incluso si está vencida, e informa esa cobertura.

## 3. Cómo se calcula el veredicto

Primero se normaliza la entrada. Una IP puede coincidir con una dirección exacta o
pertenecer a una red CIDR. Para `a.example.org` se busca el dominio y sus padres.
Para una URL se busca la URL exacta normalizada y también su host. El programa no
abre la URL ni resuelve el dominio.

| Coincidencias | Veredicto |
| --- | --- |
| Al menos una fuente de confianza alta: Spamhaus DROP, OpenPhish, PhishTank, CERT.pl o Emerging Threats | Malicioso (`malicious`) |
| Solo hay coincidencias con CINS o nodos de salida de Tor | Sospechoso (`suspicious`) |
| No hay coincidencias en las copias disponibles | Sin datos (`no data`) |

Por ejemplo, si una IP aparece en Tor y en Spamhaus DROP, el veredicto es malicioso y
se listan las dos fuentes. Una coincidencia con solo Tor es contexto: no demuestra
actividad maliciosa. Sin datos tampoco significa «seguro»: mirá si las fuentes están
vigentes antes de decidir. No hay una puntuación numérica ni un bloqueo automático.
El orden CVSS y la marca KEV del comando `cves` son un informe aparte; no modifican
el veredicto de un indicador.

## 4. Exportar y cargar indicadores

STIX (*Structured Threat Information Expression*) es un estándar de OASIS para
intercambiar inteligencia de amenazas. El JSON de ThreatPulse es un `bundle` STIX 2.1:
cada `indicator` lleva un patrón que describe qué buscar. Por ejemplo,
`[domain-name:value = 'blocked.example.test']` busca un dominio exacto;
`[ipv4-addr:value ISSUBSET '192.0.2.0/24']` busca una IP que pertenezca a la red.
El bundle conserva la fuente mediante etiquetas y referencias externas, y la fecha
de la copia local en `valid_from`. Cada exportación genera identificadores STIX nuevos.

El CSV, en cambio, guarda valores para cruzarlos con eventos en una búsqueda:
`type,value,source,observed_at`. `observed_at` es la fecha UTC de escritura del
archivo de caché, no la primera observación del proveedor. Un mismo valor puede
aparecer en más de una fuente. Usá el CSV como datos de lookup, no como planilla.

```sh
threatpulse update
threatpulse export --format stix --output dominios.json --type domain --source cert-pl
threatpulse export --format csv --output dominios.csv --type domain --source cert-pl
```

`export` no usa la red, incluso si el TTL venció. Para un análisis actual, primero
revisá el resultado de `update`. Usá instancias autorizadas y respetá los términos
de cada fuente: exportar no concede derecho a redistribuir. Algunos importadores
solo admiten un subconjunto de patrones STIX; verificá en particular los CIDR y
las etiquetas de contexto antes de habilitar reglas o publicar datos.

### OpenCTI y MISP (STIX)

1. En [OpenCTI](https://docs.opencti.io/latest/usage/import-files/), comprobá que
   esté habilitado el conector `ImportFileStix`. En **Data import and analyst
   workbenches**, subí `dominios.json` y ejecutá el conector para ese archivo.
   Revisá los indicadores y sus patrones en el *workbench* antes de confirmar.
2. En [MISP](https://github.com/MISP/misp-stix/blob/main/documentation/README.md),
   abrí la lista de eventos, elegí **Import from… → STIX 2**, y subí
   `dominios.json` en una instancia con soporte para STIX 2.1. Verificá los
   atributos del evento creado; revisá los permisos de distribución y los flags
   IDS antes de publicarlo.

### Microsoft Sentinel (STIX)

1. En **Microsoft Sentinel → Threat management → Threat intelligence**, elegí
   **Import → Import using a file → JSON**. El
   [formato de carga de Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/indicators-bulk-file-import)
   pide un arreglo JSON de objetos STIX, no el bundle completo. Extraelo, por ejemplo:

   ```sh
   jq '.objects // []' dominios.json > dominios-sentinel.json
   ```

2. Subí `dominios-sentinel.json` con un nombre de fuente (por ejemplo,
   `ThreatPulse-CERT.pl`). Revisá el resultado en **Manage file imports** y
   buscá un indicador importado para confirmar el patrón y la fecha.

### Splunk (CSV)

1. En **Settings → Lookups → Lookup table files → Add new**, elegí la aplicación
   de destino y subí `dominios.csv`. Comprobá el archivo con
   `| inputlookup dominios.csv`.
2. En una búsqueda con eventos cuyo campo de dominio se llame `dest_domain`,
   agregá `| lookup dominios.csv value AS dest_domain OUTPUT source AS ioc_source observed_at AS ioc_observed_at`.
   Ajustá el campo a tus eventos; este ejemplo compara dominios exactos.
3. Para cruzar redes de Spamhaus con IP, exportá esas fuentes a un CSV separado
   y creá una definición de lookup con tipo de coincidencia `CIDR(value)`.

### Elastic (CSV)

1. En Kibana, buscá **File Data Visualizer**, seleccioná `dominios.csv` e iniciá
   **Import → Advanced**. En una versión compatible con ES|QL `LOOKUP JOIN`,
   creá el índice `threatpulse-dominios` con `index.mode` igual a `lookup`.
   Mapeá `value`, `type` y `source` como `keyword` y `observed_at` como `date`.
2. Confirmá la carga con `FROM threatpulse-dominios | LIMIT 5` en Discover en
   modo ES|QL. Para cruzar dominios con eventos que tengan un campo
   `destination.domain` de tipo `keyword`, adaptá la siguiente búsqueda:

   ```text
   FROM logs-*
   | EVAL value = destination.domain
   | LOOKUP JOIN threatpulse-dominios ON value
   | WHERE observed_at IS NOT NULL
   ```

   El ejemplo usa coincidencia exacta. Para rangos CIDR se necesita una
   estrategia con tipos y consultas de rangos, no un join de texto.
