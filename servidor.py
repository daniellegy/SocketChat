import socket
import threading
import hashlib
import base64
import struct
import json
from datetime import datetime

# ═══════════════════════════════════════════════════════
#  CONSTANTES
# ═══════════════════════════════════════════════════════
HOST      = '0.0.0.0'
PORT      = 9000
MAGIC     = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'  # RFC 6455
COLORES   = ['#FF6B6B','#4ECDC4','#45B7D1','#96CEB4',
             '#FFEAA7','#DDA0DD','#98D8C8','#F7DC6F']

# ═══════════════════════════════════════════════════════
#  ESTADO GLOBAL
# ═══════════════════════════════════════════════════════
clientes  = {}   # { socket: { nombre, color, addr } }
lock      = threading.Lock()

# ═══════════════════════════════════════════════════════
#  SERVIDOR HTTP MÍNIMO — sirve cliente.html al navegador
# ═══════════════════════════════════════════════════════
def servir_http(conn, _addr):
    """
    Lee la petición HTTP GET y responde con el archivo
    cliente.html usando TCP crudo — sin frameworks.
    """
    try:
        conn.recv(4096)   # Leer petición HTTP (la ignoramos)
        with open('cliente.html', 'rb') as f:
            cuerpo = f.read()
        respuesta = (
            b'HTTP/1.1 200 OK\r\n'
            b'Content-Type: text/html; charset=utf-8\r\n'
            b'Connection: close\r\n'
            b'Content-Length: ' + str(len(cuerpo)).encode() + b'\r\n'
            b'\r\n' + cuerpo
        )
        conn.sendall(respuesta)
    except Exception as e:
        print(f'[HTTP] Error: {e}')
    finally:
        conn.close()

# ═══════════════════════════════════════════════════════
#  HANDSHAKE WEBSOCKET — implementado a mano con TCP
# ═══════════════════════════════════════════════════════
def hacer_handshake(conn):
    """
    El navegador envía un HTTP Upgrade Request.
    Nosotros lo leemos byte a byte, extraemos la clave
    Sec-WebSocket-Key, calculamos la respuesta con SHA1
    y respondemos — todo a mano sobre TCP crudo.

    Flujo RFC 6455:
      1. Leer cabeceras HTTP crudas
      2. Extraer Sec-WebSocket-Key
      3. Concatenar con MAGIC string
      4. SHA1 → Base64
      5. Responder HTTP 101 Switching Protocols
    """
    datos = b''
    # Leer hasta encontrar el fin de cabeceras HTTP (\r\n\r\n)
    while b'\r\n\r\n' not in datos:
        chunk = conn.recv(1024)
        if not chunk:
            return False
        datos += chunk

    # Mostrar los bytes crudos que llegaron del navegador
    print('\n[TCP CRUDO] Bytes recibidos del navegador:')
    print(datos.decode('utf-8', errors='ignore'))

    cabeceras = datos.decode('utf-8', errors='ignore')

    # Verificar que es un Upgrade a WebSocket
    if 'Upgrade: websocket' not in cabeceras:
        return False

    # Extraer Sec-WebSocket-Key
    clave_cliente = ''
    for linea in cabeceras.split('\r\n'):
        if 'Sec-WebSocket-Key' in linea:
            clave_cliente = linea.split(': ')[1].strip()
            break

    if not clave_cliente:
        return False

    # Calcular la respuesta: SHA1(clave + MAGIC) → Base64
    clave_respuesta = base64.b64encode(
        hashlib.sha1((clave_cliente + MAGIC).encode()).digest()
    ).decode()

    # Responder con HTTP 101 Switching Protocols
    respuesta = (
        'HTTP/1.1 101 Switching Protocols\r\n'
        'Upgrade: websocket\r\n'
        'Connection: Upgrade\r\n'
        f'Sec-WebSocket-Accept: {clave_respuesta}\r\n'
        '\r\n'
    )
    conn.sendall(respuesta.encode())
    print('[TCP CRUDO] Respuesta enviada al navegador:')
    print(respuesta)
    print(f'[WS] Handshake completado')
    return True

# ═══════════════════════════════════════════════════════
#  FRAMING WEBSOCKET — leer frames TCP crudos
# ═══════════════════════════════════════════════════════
def leer_frame(conn):
    """
    El protocolo WebSocket envuelve cada mensaje en un
    'frame' con esta estructura binaria (RFC 6455):

    Byte 0:  [FIN(1)][RSV(3)][OPCODE(4)]
    Byte 1:  [MASK(1)][PAYLOAD_LEN(7)]
    Bytes 2-9: Extended payload length (si aplica)
    Bytes N:   Masking key (4 bytes, solo cliente→servidor)
    Bytes M:   Payload data

    Nosotros lo parseamos manualmente bit a bit.
    """
    try:
        # Leer primeros 2 bytes — cabecera del frame
        cabecera = _recv_exacto(conn, 2)
        if not cabecera:
            return None

        # Mostrar los bytes crudos de la cabecera
        print(f'[FRAME] Bytes crudos: {cabecera.hex()} → byte0={cabecera[0]:08b} byte1={cabecera[1]:08b}')

        # Byte 0: extraer FIN y OPCODE
        byte0  = cabecera[0]
        byte1  = cabecera[1]
        opcode = byte0 & 0x0F   # últimos 4 bits
        masked = byte1 & 0x80   # bit de máscara
        longitud = byte1 & 0x7F # últimos 7 bits

        # Opcode 8 = cierre de conexión
        if opcode == 8:
            return None

        # Determinar longitud real del payload
        if longitud == 126:
            # Próximos 2 bytes son la longitud real
            longitud = struct.unpack('>H', _recv_exacto(conn, 2))[0]
        elif longitud == 127:
            # Próximos 8 bytes son la longitud real
            longitud = struct.unpack('>Q', _recv_exacto(conn, 8))[0]

        # Leer masking key (4 bytes) — siempre presente en cliente→servidor
        mascara = _recv_exacto(conn, 4) if masked else None

        # Leer payload crudo
        payload_crudo = _recv_exacto(conn, longitud)
        if payload_crudo is None:
            return None

        # Desenmascarar XOR byte a byte
        if mascara:
            payload = bytes(
                payload_crudo[i] ^ mascara[i % 4]
                for i in range(len(payload_crudo))
            )
        else:
            payload = payload_crudo

        return payload.decode('utf-8', errors='ignore')

    except Exception:
        return None


def _recv_exacto(conn, n):

    """Lee exactamente n bytes del socket TCP."""
    datos = b''
    while len(datos) < n:
        chunk = conn.recv(n - len(datos))
        if not chunk:
            return None
        datos += chunk
    return datos


# ═══════════════════════════════════════════════════════
#  FRAMING WEBSOCKET — escribir frames TCP crudos
# ═══════════════════════════════════════════════════════
def escribir_frame(conn, mensaje):
    """
    Construye un WebSocket frame manualmente y lo envía
    por TCP crudo hacia el cliente (navegador).

    Estructura del frame de servidor→cliente (sin máscara):
    Byte 0:  10000001 = FIN=1, OPCODE=1 (texto)
    Byte 1:  0 + longitud (sin máscara servidor→cliente)
    Bytes N: Payload UTF-8
    """
    try:
        payload = mensaje.encode('utf-8')
        longitud = len(payload)

        # Byte 0: FIN=1, OPCODE=1 (frame de texto)
        frame = bytes([0x81])

        # Byte 1+: longitud del payload
        if longitud <= 125:
            frame += bytes([longitud])
        elif longitud <= 65535:
            frame += bytes([126]) + struct.pack('>H', longitud)
        else:
            frame += bytes([127]) + struct.pack('>Q', longitud)

        frame += payload
        conn.sendall(frame)
        return True
    except Exception:
        return False

# ═══════════════════════════════════════════════════════
#  DIFUSIÓN — los 4 modos sobre TCP crudo
# ═══════════════════════════════════════════════════════
def broadcast(payload, excluir=None):
    """Envía a TODOS los clientes conectados."""
    with lock:
        destinatarios = [s for s in clientes if s != excluir]
    for s in destinatarios:
        escribir_frame(s, payload)

def unicast(payload, nombre_dest):
    """Envía a UN solo cliente por nombre."""
    with lock:
        destino = next(
            (s for s, info in clientes.items()
             if info['nombre'] == nombre_dest), None
        )
    if destino:
        escribir_frame(destino, payload)
        return True
    return False

def multicast(payload, nombres_dest):
    """Envía a un SUBCONJUNTO de clientes seleccionados."""
    with lock:
        destinos = [
            s for s, info in clientes.items()
            if info['nombre'] in nombres_dest
        ]
    for s in destinos:
        escribir_frame(s, payload)

def anycast(payload, excluir=None):
    """Envía a UN cliente elegido al azar."""
    import random
    with lock:
        candidatos = [s for s in clientes if s != excluir]
    if not candidatos:
        return None
    elegido = random.choice(candidatos)
    escribir_frame(elegido, payload)
    return clientes[elegido]['nombre']

# ═══════════════════════════════════════════════════════
#  MANEJO DE CADA CLIENTE WebSocket
# ═══════════════════════════════════════════════════════
def manejar_cliente_ws(conn, addr):
    nombre = None
    try:
        # Primer mensaje: registro del nombre
        raw = leer_frame(conn)
        if not raw:
            return
        datos = json.loads(raw)
        nombre = datos.get('nombre', f'Usuario_{addr[1]}').strip()[:20]

        # Validar nombre duplicado
        with lock:
            if any(i['nombre'].lower() == nombre.lower()
                   for i in clientes.values()):
                escribir_frame(conn, json.dumps({
                    'tipo': 'error',
                    'texto': f'El nombre "{nombre}" ya está en uso.'
                }))
                return

            # Asignar color y registrar cliente
            color = COLORES[len(clientes) % len(COLORES)]
            clientes[conn] = {'nombre': nombre, 'color': color, 'addr': addr}

        print(f'[WS] Registrado: {nombre} desde {addr}')

        # Confirmar bienvenida
        escribir_frame(conn, json.dumps({
            'tipo': 'bienvenida',
            'nombre': nombre,
            'color': color
        }))

        # Notificar a todos
        broadcast(json.dumps({
            'tipo': 'sistema',
            'texto': f'{nombre} se unió al chat 🎉'
        }), excluir=conn)

        # Enviar lista de usuarios a todos
        _enviar_lista()

        # ── Bucle principal de mensajes ──────────────────
        while True:
            raw = leer_frame(conn)
            if raw is None:
                break

            try:
                datos = json.loads(raw)
            except json.JSONDecodeError:
                continue

            tipo = datos.get('tipo')
            texto = datos.get('texto', '').strip()
            if not texto:
                continue

            hora = datetime.now().strftime('%H:%M')

            if tipo == 'broadcast':
                payload = json.dumps({
                    'tipo': 'mensaje', 'modo': 'broadcast',
                    'nombre': nombre, 'color': color,
                    'texto': texto, 'hora': hora,
                    'destinatario': 'Todos'
                })
                broadcast(payload)

            elif tipo == 'unicast':
                dest = datos.get('destinatario', '')
                payload = json.dumps({
                    'tipo': 'mensaje', 'modo': 'unicast',
                    'nombre': nombre, 'color': color,
                    'texto': texto, 'hora': hora,
                    'destinatario': dest
                })
                escribir_frame(conn, payload)
                if not unicast(payload, dest):
                    escribir_frame(conn, json.dumps({
                        'tipo': 'sistema',
                        'texto': f'⚠️ Usuario "{dest}" no encontrado.'
                    }))

            elif tipo == 'multicast':
                dests = datos.get('destinatarios', [])
                if not dests:
                    escribir_frame(conn, json.dumps({
                        'tipo': 'sistema',
                        'texto': '⚠️ Selecciona al menos un destinatario.'
                    }))
                    continue
                payload = json.dumps({
                    'tipo': 'mensaje', 'modo': 'multicast',
                    'nombre': nombre, 'color': color,
                    'texto': texto, 'hora': hora,
                    'destinatario': ', '.join(dests)
                })
                escribir_frame(conn, payload)
                multicast(payload, dests)

            elif tipo == 'anycast':
                # Elegir un destinatario al azar (excluyendo al remitente)
                import random
                with lock:
                    candidatos = [(s, i) for s, i in clientes.items() if s != conn]
                if not candidatos:
                    escribir_frame(conn, json.dumps({
                        'tipo': 'sistema',
                        'texto': '⚠️ No hay otros usuarios conectados.'
                    }))
                    continue
                dest_conn, dest_info = random.choice(candidatos)
                elegido = dest_info['nombre']

                # Se envía como unicast privado — el cliente lo tratará igual
                # que un mensaje directo. Se incluye anycast_origin=True para
                # que el remitente vea a quién llegó.
                payload_dest = json.dumps({
                    'tipo': 'mensaje', 'modo': 'unicast',
                    'nombre': nombre, 'color': color,
                    'texto': texto, 'hora': hora,
                    'destinatario': elegido,
                    'anycast_origin': True
                })
                # Al elegido le llega como mensaje privado normal
                escribir_frame(dest_conn, payload_dest)

                # Al remitente también se le envía su copia (para ver el historial)
                escribir_frame(conn, payload_dest)

                # Confirmación visual al remitente
                escribir_frame(conn, json.dumps({
                    'tipo': 'sistema',
                    'texto': f'⚡ Anycast: tu mensaje fue enviado en privado a {elegido}'
                }))

    except Exception as e:
        print(f'[WS] Error con {nombre or addr}: {e}')
    finally:
        with lock:
            clientes.pop(conn, None)
        conn.close()
        if nombre:
            print(f'[WS] Desconectado: {nombre}')
            broadcast(json.dumps({
                'tipo': 'sistema',
                'texto': f'{nombre} abandonó el chat 👋'
            }))
            _enviar_lista()


def _enviar_lista():
    """Envía la lista de usuarios a todos los clientes."""
    with lock:
        lista = [{'nombre': i['nombre'], 'color': i['color']}
                 for i in clientes.values()]
    broadcast(json.dumps({'tipo': 'lista_usuarios', 'usuarios': lista}))


# ═══════════════════════════════════════════════════════
#  DISPATCHER — distingue HTTP de WebSocket
# ═══════════════════════════════════════════════════════
def dispatcher(conn, addr):
    """
    El mismo socket TCP crudo recibe tanto peticiones HTTP
    (para servir el HTML) como upgrades WebSocket.
    Leemos los primeros bytes para distinguirlos.
    """
    try:
        primeros = conn.recv(4096, socket.MSG_PEEK)
        if primeros.startswith(b'GET') and b'Upgrade: websocket' in primeros:
            # Es un WebSocket upgrade
            if hacer_handshake(conn):
                manejar_cliente_ws(conn, addr)
        else:
            # Es una petición HTTP normal — servir el HTML
            servir_http(conn, addr)
    except Exception as e:
        print(f'[Dispatcher] Error: {e}')
        conn.close()


# ═══════════════════════════════════════════════════════
#  PUNTO DE ENTRADA
# ═══════════════════════════════════════════════════════
if __name__ == '__main__':
    # Crear socket TCP crudo
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    servidor.bind((HOST, PORT))
    servidor.listen(10)

    print('=' * 52)
    print('  🚀 Servidor TCP corriendo')
    print(f'  📡 Escuchando en {HOST}:{PORT}')
    print(f'  🌐 Abre: http://localhost:{PORT}')
    print('  🔌 Sin frameworks — socket nativo Python')
    print('  📦 Módulo: socket (built-in)')
    print('=' * 52)

    while True:
        conn, addr = servidor.accept()
        hilo = threading.Thread(
            target=dispatcher,
            args=(conn, addr),
            daemon=True
        )
        hilo.start()