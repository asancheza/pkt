# pkt

Explorador de paquetes en **Rust**, con **TUI y web local simultaneas**.
Captura propia en Linux usando `AF_PACKET`: no ejecuta `tcpdump`, no enlaza
`libpcap` y no depende de Wireshark.

## Compilar y ejecutar en Linux

Binarios estaticos para Linux amd64 y arm64 en
[Releases](https://github.com/asancheza/pkt/releases/tag/v0.3.0).
El instalador descarga mediante HTTPS, comprueba SHA256SUMS e instala en
`~/.local/bin`, sin sudo ni permisos de captura:

```sh
curl -fL --proto '=https' --proto-redir '=https' \
  https://raw.githubusercontent.com/asancheza/pkt/v0.3.0/install.sh -o install-pkt.sh
# Revisa el script antes de ejecutarlo.
sh install-pkt.sh
pkt --trace google.com --web
```

Los checksums detectan descargas corruptas; no son una firma independiente.
Tambien puedes compilar desde el codigo:

Requiere Rust estable con soporte de edition 2024 y una interfaz de red.

```sh
cargo build --release
./target/release/pkt --interfaces
```

La opcion recomendada es conceder solo `CAP_NET_RAW` al binario compilado.
`setcap` normalmente viene en `libcap2-bin` (Debian/Ubuntu) o `libcap` (Fedora).
Concede esta capacidad solo a un binario de confianza y limita quien puede
ejecutarlo: cualquier usuario con acceso de ejecucion podra capturar.

```sh
sudo setcap cap_net_raw=ep ./target/release/pkt
./target/release/pkt --interface eth0 --tui --web
```

Sustituye `eth0` por una interfaz de `--interfaces`, por ejemplo `wlan0` o `lo`.
Al recompilar, vuelve a aplicar `setcap`. Para retirar el permiso:

```sh
sudo setcap -r ./target/release/pkt
```

Tambien puedes abrir el socket mediante `sudo` desde una cuenta normal:

```sh
sudo ./target/release/pkt --interface eth0 --tui --web
```

En ambos casos, despues de abrir el socket y antes de iniciar hilos, el programa
descarta las capabilities. Con `sudo` tambien elimina los grupos suplementarios
y cambia al UID/GID del usuario original. La TUI, el decodificador y el servidor
no se ejecutan como root. Se rechaza una ejecucion directamente como root sin
usuario original de `sudo`.

La URL exacta aparece al arrancar y en el pie de la TUI:
`http://127.0.0.1:8790/<token-aleatorio>/`. El token cambia en cada ejecucion;
no uses solamente la raiz del servidor. Abre esa URL en el navegador.

```sh
# Solo terminal; es el modo predeterminado en una terminal interactiva
./target/release/pkt -i eth0

# Solo web; puerto automatico si el habitual esta ocupado
./target/release/pkt -i eth0 --web --port 0

# Ambas vistas, con filtro de visualizacion inicial
./target/release/pkt -i eth0 --tui --web --filter "tcp 443"

# Hasta 1024 bytes por paquete en lugar de los 256 predeterminados
./target/release/pkt -i eth0 --snaplen 1024 --web
```

## Interfaz

- TUI: `q` salir, `Space` pausar la vista, `/` editar filtro, `Enter` terminar
  edicion, `Esc` limpiar filtro fuera de edicion, flechas o `j/k` seleccionar,
  `g` primer paquete retenido, `G` seguir el ultimo.
- Web: filtros por protocolo, busqueda, seleccion de paquetes, capas
  decodificadas, bytes hex/ASCII, actividad y exportacion JSON. Navegacion
  Packets / Connections / Investigate domain, inspector redimensionable y
  paleta de comandos con Ctrl-K / Cmd-K.
- `Ctrl-C` cierra la captura y las dos vistas.

**Pausar la vista no detiene la captura.** Los filtros son locales, no filtros
BPF: cada termino debe aparecer en protocolo, origen, destino o informacion.
No reducen el trafico recibido por el motor. La web muestra hasta 400 filas
coincidentes y busca sobre sus ultimos 2000 paquetes recibidos; la TUI busca sobre
los ultimos 2000 retenidos por el motor. Se advierte si el navegador se queda
atras respecto a esa ventana.

## Investigar un dominio

```sh
# DNS -> TCP -> TLS verificado -> HEAD /; informe JSON por stdout
pkt --trace google.com

# Panel sin captura ni CAP_NET_RAW; precarga el nombre, no envia sondas hasta pulsar
pkt --trace google.com --web

# Captura y diagnostico activo desde la pestana Investigate domain
pkt -i eth0 --web
```

La linea temporal muestra DNS, conexion TCP, TLS con certificado y hostname
verificados, primer byte y respuesta HTTP. La ruta utiliza sondas UDP IPv4 con
TTL creciente y la cola de errores ICMP de Linux: hasta 24 saltos, una sonda
por salto y 500 ms de espera. No necesita ejecutar traceroute. Los saltos sin
respuesta no demuestran una averia. Usa la ruta del sistema, no fuerza la
interfaz de captura. IPv6 admite HTTPS pero no ruta de saltos.

Solo se investigan hostnames resueltos a direcciones publicas. Se fija una
direccion validada para evitar una segunda resolucion durante la conexion.
Cada solicitud activa DNS, HTTPS y sondas de red; no es captura pasiva.
Los redirects se muestran sin seguirlos; no carga recursos ni descifra trafico
capturado. El tiempo HTTP incluye el del primer byte. El historial conserva
ocho informes solo en memoria del navegador; puede exportarse JSON.

Cada fase de la investigacion tiene un **inspector desplegable**: direcciones
resueltas y politica DNS, endpoint/puerto TCP, SNI, version y cipher suite TLS,
ALPN y datos del certificado (subject, issuer, validez, SAN y serial).
HTTP incluye la peticion enviada, cabeceras finales, bytes e informativas.
Las cookies, autorizaciones, nonces CSP y cabeceras con token/api-key/secret se redactan
antes de enviarse al navegador o exportarse; revisa los demas campos antes
de compartir. No se inventan TTLs DNS ni una cadena CNAME: el resolver del
sistema no los expone. En Linux cada salto permite inspeccionar tipo y codigo
ICMP recibidos, sin sustituir una ausencia de respuesta por datos ficticios.

Connections agrupa TCP/UDP bidireccionalmente por endpoints, muestra bytes,
numero de paquetes, intervalo y flags observados, y permite abrir sus paquetes.
Todo corresponde a los **2000 paquetes retenidos**, no a una sesion TCP completa.
Un mismo 5-tuple reutilizado puede aparecer en el mismo grupo. No se infieren
retransmisiones ni se afirma reconstruccion de streams. El boton de correlacion
del dominio filtra IPs observadas: no prueba que cada paquete pertenezca a esa
solicitud, especialmente en IPs compartidas.

## Abrir una captura existente

El lector PCAP tambien esta implementado desde cero. Acepta PCAP clasico 2.4,
ambos endianness y timestamps micro/nanosegundos, con Ethernet, raw IP o Linux
cooked v1/v2. **No admite PCAPNG**.

```sh
./target/release/pkt --read captura.pcap --tui --web
```

No requiere permisos de captura. En macOS se puede compilar y usar este modo
offline, pero **la captura en vivo es exclusivamente para Linux**. El archivo
se ingiere sin reproducir sus tiempos originales y queda disponible hasta salir.
La interfaz lo marca como archivo offline, no como trafico en vivo.

## Alcance y privacidad

Decodifica Ethernet, VLAN, ARP, IPv4/IPv6, extensiones IPv6 habituales, TCP, UDP,
cabeceras DNS sobre UDP e ICMP/ICMPv6. No hace resolucion DNS inversa, reensamblado
de flujos TCP/IP, validacion de checksums ni descifrado TLS/QUIC. No identifica
HTTP/HTTPS solo por el numero de puerto. Los fragmentos no iniciales no se
interpretan como cabeceras de transporte.

La captura pasiva no activa modo promiscuo ni inyecta paquetes. Las
investigaciones activas si envian solicitudes HTTPS y sondas UDP. `AF_PACKET` observa solo el
namespace de red e interfaz seleccionados. Loopback puede producir copias de
entrada/salida del mismo paquete; no se deduplican. En enlaces no Ethernet ni
raw IP se muestran los bytes sin afirmar que estan decodificados.
En captura en vivo se excluyen del visor los flujos hacia/desde el puerto
loopback del propio panel web, para evitar que sus consultas generen trafico
recursivo en la interfaz. No se altera un archivo PCAP abierto offline.

Los contadores de volumen usan la longitud del paquete en el socket, no solo
los bytes retenidos. Las estadisticas de protocolos son acumuladas. La actividad
mide la ingesta de los ultimos 60 segundos; los drops son los informados por
`PACKET_STATISTICS`, separados de los paquetes que salen de la ventana de UI.

Se conservan como maximo 2000 paquetes, 256 bytes por paquete por defecto
(`--snaplen 64..65535`). **Los bytes pueden contener datos sensibles o trafico
sin cifrar.** No se guardan capturas automaticamente ni se envian datos a
servicios externos. Exportar JSON incluye los bytes retenidos de todos los
paquetes coincidentes en la ventana del navegador, no solo las 400 filas.

La web solo escucha en IPv4 loopback, exige una ruta aleatoria y no habilita
CORS. No expongas el puerto ni compartas su URL; el token no protege frente a
otros procesos del mismo usuario. Solo captura redes y equipos autorizados.

## Desarrollo

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
```

Las pruebas usan paquetes sinteticos y archivos temporales; no requieren root
ni leen trafico real.

## Web del proyecto / GitHub Pages

La landing y la documentacion estatica estan en `docs/`, independientes del
panel de captura de `web/`. No requieren dependencias ni compilacion:

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory docs
```

Abre `http://127.0.0.1:8080/`. Las imagenes muestran la aplicacion real con un
PCAP generado de direcciones de documentacion, no trafico privado. La captura
de diagnostico muestra una solicitud activa real a google.com.
El selector de tema solo cambia la web del proyecto, no la aplicacion instalada.

Web publicada: [pkt](https://alejandrosanchezacosta.com/pkt/).
El repositorio [asancheza/pkt](https://github.com/asancheza/pkt) contiene
el motor Rust, TUI, panel local, instalador y la web del proyecto.

GitHub Pages sirve la carpeta `/docs` de la rama `main`, con HTTPS activado,
`.nojekyll` y rutas relativas. El panel local de captura es independiente
de esta web estatica.
