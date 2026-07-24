# dumplive

**Español** | [English](README.en.md)

Un volcador de memoria de proceso en vivo, de solo lectura y sin dependencias,
para procesos Windows protegidos por un packer que descifra bajo demanda
(Themida y similares). Existe para darle a Ghidra (o cualquier otro
desensamblador) los bytes que el análisis estático no puede ver.

## Por qué

Un packer que descifra bajo demanda deja la mayoría de las secciones de un
binario protegido en ceros o cifradas en disco: el análisis estático choca
contra relleno, porque el loader nunca escribió los bytes reales en la tabla
de secciones que lee tu desensamblador. El proceso *corriendo* no tiene ese
lujo: tiene que descifrar cada página de código antes de que la CPU pueda
ejecutarla, así que los bytes reales quedan en RAM mientras ese código se haya
ejecutado al menos una vez. Volcar la imagen viva recupera exactamente lo que
un desensamblador estático no puede ver.

Esto solo captura lo que se ejecutó realmente en una sesión — un packer que
descifra bajo demanda nunca descifra los caminos de código que no tomaste.
Para eso está `--merge`: varias corridas en distintos momentos de la vida de
un programa acumulan más código en el mismo dump, cada una rellenando los
huecos que dejaron las otras.

## Diseño

- **Destino explícito, sin adivinar.** `--pid` y `--process` son ambos
  obligatorios — la herramienta nunca asume cuál proceso es "el correcto".
- **Chequeo de correctitud independiente de la build.** En vez de una tabla
  fija de direcciones virtuales conocidas, el chequeo es una estadística a
  nivel de página más un puñado de offsets de prueba elegidos
  automáticamente (el entry point del PE, la primera y última página no
  vacía). Las direcciones virtuales cambian entre builds, así que una tabla
  fija dejaría de tener sentido en silencio apenas cambia el binario destino.
- **Cero dependencias.** Solo `ctypes` + la biblioteca estándar. Copiá este
  único archivo a cualquier lado y correlo; no importa nada más.
- **Solo lectura, garantizado por el sistema operativo.** El proceso se abre
  con `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` únicamente — nunca
  `PROCESS_VM_WRITE`. Eso lo hace cumplir el propio `OpenProcess`, no es solo
  una promesa en un docstring. El único efecto que esta herramienta puede
  tener sobre el proceso destino es la suspensión de threads de `--freeze`,
  opcional y siempre revertida.

## Uso

```
python dump_live_image.py --pid 1234 --process game.exe
python dump_live_image.py --pid 1234 --process game.exe --freeze
python dump_live_image.py --pid 1234 --process game.exe --merge out/manifest.json
```

| Flag | Default | Qué hace |
|---|---|---|
| `--pid` | *(obligatorio)* | PID del proceso destino |
| `--process` | `main.exe` | Nombre del ejecutable, usado para resolver la base del módulo |
| `--out` | `./dump_<pid>` | Directorio de salida |
| `--freeze` | apagado | Suspende todos los threads durante la copia para un snapshot coherente, no desgarrado (el proceso no va a responder mientras está congelado) |
| `--merge MANIFEST_OR_BIN` | — | Acumula sobre un dump anterior (un `manifest.json`, o un `.bin` crudo emparejado con `--merge-base`) |
| `--merge-base` | — | Dirección base para un `.bin` crudo pasado a `--merge` (acepta hex con prefijo `0x`) |
| `--no-extra-modules` | apagado | No volcar allocaciones ejecutables fuera de la imagen principal |
| `--include-system` | apagado | Volcar también módulos bajo `%SystemRoot%` (se saltean por default) |
| `--max-extra-mb` | ver `--help` | Tope por allocación extra, en MiB |

## Salida

- `<pid>_image.bin` — la imagen volcada, con la cola vacía recortada
- `manifest.json` — cada región volcada con su base/tamaño/protección real
  (`R-X`, `RW-`, ...) y tipo, más cualquier módulo extra fuera de la imagen
- `mod_<base>_<name>.bin` — un archivo por cada allocación ejecutable
  encontrada fuera de la imagen principal (código mapeado a mano, módulos
  inyectados, cualquier cosa sin entrada de módulo normal)

## Cargar el resultado en Ghidra

1. `File > Import File > <pid>_image.bin`
   Format: `Raw Binary`
   Options... > Base Address: el valor `image.lo` de `manifest.json`
2. Usá la lista `regions` de `manifest.json` para partir el blob importado en
   bloques de memoria con permisos R/W/X reales — un solo bloque plano hace
   que el decompilador trate datos como código y viceversa.

## Requisitos

Solo Windows (usa `kernel32` Toolhelp32, `VirtualQueryEx`,
`ReadProcessMemory`). Python 3.9+, solo biblioteca estándar.

## Tests

```
python -m pytest test_dump_live_image.py -q
```
