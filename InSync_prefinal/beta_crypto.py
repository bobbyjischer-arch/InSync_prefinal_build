import asyncio
import hashlib
import os
import struct
from typing import Tuple, Optional

from Crypto.Protocol.KDF import HKDF
from Crypto.Random import get_random_bytes
from Crypto.Cipher import AES
from Crypto.Util.number import long_to_bytes, bytes_to_long
import tgcrypto  # ige256_encrypt / ige256_decrypt


# ============================================================
# 1. Вспомогательные функции для работы с MTProto 2.0
# ============================================================

class MTProtoCore:
    """Ядро шифрования MTProto 2.0 с фиксированным auth_key"""

    def __init__(self, auth_key: bytes):
        if len(auth_key) != 256:
            raise ValueError("Auth key must be 256 bytes")
        self.auth_key = auth_key

    def _compute_msg_key(self, data: bytes) -> bytes:
        """Вычисление 16-байтного msg_key"""
        auth_key_part = self.auth_key[:32]
        return hashlib.sha256(auth_key_part + data).digest()[8:24]

    def _derive_aes_params(self, msg_key: bytes, is_outgoing: bool) -> Tuple[bytes, bytes]:
        """Получение aes_key (32B) и aes_iv (32B) по схеме MTProto 2.0"""
        x = 0 if is_outgoing else 8
        # AES key
        sha_key_a = hashlib.sha256(msg_key + self.auth_key[x+88:x+120]).digest()
        sha_key_b = hashlib.sha256(self.auth_key[x+112:x+144] + msg_key).digest()
        aes_key = sha_key_a[:16] + sha_key_b[:16]
        # AES IV
        sha_iv_a = hashlib.sha256(self.auth_key[x+120:x+152] + msg_key).digest()
        sha_iv_b = hashlib.sha256(msg_key + self.auth_key[x+64:x+96]).digest()
        aes_iv = sha_iv_a[:16] + sha_iv_b[:16]
        return aes_key, aes_iv

    def encrypt(self, plaintext: bytes) -> bytes:
        """Шифрует plaintext + случайный padding, возвращает msg_key + encrypted_data"""
        # Добавляем padding от 12 до 1024 байт
        pad_len = (os.urandom(1)[0] & 0x7F) + 12  # 12..139? лучше как в MTProto: от 12 до 1024
        # упрощённо: 12..(12+255)
        pad = os.urandom(pad_len)
        to_encrypt = plaintext + pad
        # Выравнивание до 16 байт уже гарантировано, но для уверенности:
        if len(to_encrypt) % 16 != 0:
            to_encrypt += b'\x00' * (16 - len(to_encrypt) % 16)

        msg_key = self._compute_msg_key(to_encrypt)
        aes_key, aes_iv = self._derive_aes_params(msg_key, is_outgoing=True)
        encrypted = tgcrypto.ige256_encrypt(to_encrypt, aes_key, aes_iv)
        return msg_key + encrypted

    def decrypt(self, msg_key: bytes, encrypted_data: bytes) -> bytes:
        """Расшифровывает и проверяет целостность. Возвращает plaintext с padding'ом"""
        if len(encrypted_data) % 16 != 0:
            raise ValueError("Encrypted data length not multiple of 16")
        aes_key, aes_iv = self._derive_aes_params(msg_key, is_outgoing=False)
        decrypted = tgcrypto.ige256_decrypt(encrypted_data, aes_key, aes_iv)
        # Проверка msg_key
        computed_msg_key = self._compute_msg_key(decrypted)
        if computed_msg_key != msg_key:
            raise ValueError("Invalid msg_key: data corrupted")
        return decrypted

    def encrypt_frame(self, payload: bytes) -> bytes:
        """
        Упаковка в кадр MTProto:
        [auth_key_id (8)] + [msg_key (16)] + [encrypted]
        auth_key_id = первые 8 байт SHA1(auth_key)
        """
        auth_key_id = hashlib.sha1(self.auth_key).digest()[:8]
        msg_key_enc = self.encrypt(payload)  # это msg_key(16) + encrypted
        return auth_key_id + msg_key_enc

    def decrypt_frame(self, frame: bytes) -> bytes:
        """Разбор кадра: auth_key_id (8), msg_key(16), encrypted..."""
        if len(frame) < 8 + 16 + 16:
            raise ValueError("Frame too short")
        received_aid = frame[:8]
        expected_aid = hashlib.sha1(self.auth_key).digest()[:8]
        if received_aid != expected_aid:
            raise ValueError("Auth key ID mismatch")
        msg_key = frame[8:24]
        encrypted = frame[24:]
        plain_with_pad = self.decrypt(msg_key, encrypted)
        # Убираем padding? В MTProto padding не имеет маркера конца.
        # Для VPN мы будем передавать отдельно длину payload, поэтому здесь просто вернём
        # расшифрованное. Но по спецификации нужно анализировать TL-схему.
        # Упростим: будем считать, что padding отрезать не нужно, потому что
        # при передаче мы знаем реальную длину полезной нагрузки из заголовка кадра.
        # Для нашего протокола сделаем двойное кадрирование: внешний уровень (длина) + этот кадр.
        return plain_with_pad


# ============================================================
# 2. Обмен ключами по Diffie‑Hellman (2048 бит)
# ============================================================

def dh_generate_keypair() -> Tuple[int, int, int]:
    """
    Генерирует DH-ключи по стандартным параметрам RFC 3526 (2048-bit MODP Group)
    возвращает (private_key, public_key, prime)
    """
    # Используем группу 14 из RFC 3526
    prime_hex = (
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
    )
    prime = int(prime_hex, 16)
    generator = 2
    private = bytes_to_long(get_random_bytes(256)) % prime
    public = pow(generator, private, prime)
    return private, public, prime


def dh_compute_shared(peer_public: int, private: int, prime: int) -> bytes:
    """Вычисляет общий секрет и преобразует его в 256-байтный auth_key через HKDF"""
    shared = pow(peer_public, private, prime)
    shared_bytes = long_to_bytes(shared, (prime.bit_length() + 7) // 8)
    # HKDF для получения 256 байт
    auth_key = HKDF(shared_bytes, 256, salt=b'', hashmod=hashlib.sha256)
    return auth_key


# ============================================================
# 3. Асинхронный клиент/сервер VPN на базе MTProto
# ============================================================

class VPNProtocol(asyncio.Protocol):
    """
    Базовый класс протокола с кадрированием:
    каждый кадр: [length (4 байта, LE)] + [mtproto_frame]
    """
    def __init__(self, mtproto: MTProtoCore, is_server: bool = False):
        self.mtproto = mtproto
        self.is_server = is_server
        self._buffer = b''
        self._transport = None

    def connection_made(self, transport):
        self._transport = transport
        print(f"[{'Server' if self.is_server else 'Client'}] Connection established")

    def data_received(self, data: bytes):
        self._buffer += data
        while len(self._buffer) >= 4:
            length = struct.unpack('<I', self._buffer[:4])[0]
            if len(self._buffer) < 4 + length:
                break
            frame = self._buffer[4:4+length]
            self._buffer = self._buffer[4+length:]
            self._process_frame(frame)

    def _process_frame(self, frame: bytes):
        try:
            plain = self.mtproto.decrypt_frame(frame)
            # Здесь мы получаем расшифрованные данные – это может быть IP-пакет,
            # команда управления или что-то ещё.
            self.on_payload(plain)
        except Exception as e:
            print(f"Decryption error: {e}")
            self._transport.close()

    def send_payload(self, payload: bytes):
        """Отправляет произвольные данные, упакованные в MTProto и кадр длины"""
        encrypted_frame = self.mtproto.encrypt_frame(payload)
        header = struct.pack('<I', len(encrypted_frame))
        self._transport.write(header + encrypted_frame)

    def on_payload(self, data: bytes):
        """Этот метод переопределяется в наследниках (например, для работы с TUN)"""
        raise NotImplementedError


class VPNClientProtocol(VPNProtocol):
    def __init__(self, mtproto: MTProtoCore, tun_reader: Optional[asyncio.StreamReader] = None):
        super().__init__(mtproto, is_server=False)
        self.tun_reader = tun_reader  # откуда читать IP-пакеты (TUN)

    async def start_forwarding(self):
        """Запускает цикл чтения из TUN и отправки на сервер"""
        if not self.tun_reader:
            return
        while True:
            # Читаем IP-пакет (упрощённо – 1500 байт)
            packet = await self.tun_reader.read(1500)
            if not packet:
                break
            self.send_payload(packet)

    def on_payload(self, data: bytes):
        # Здесь расшифрованные данные от сервера -> записать в TUN
        # В реальном коде: tun_fd.write(data)
        print(f"Client received {len(data)} bytes from VPN server")
        # pass


class VPNProtocolFactory:
    def __init__(self, auth_key: bytes, is_server: bool, tun_writer=None):
        self.auth_key = auth_key
        self.is_server = is_server
        self.tun_writer = tun_writer

    def __call__(self):
        mt = MTProtoCore(self.auth_key)
        if self.is_server:
            return VPNServerProtocol(mt, self.tun_writer)
        else:
            return VPNClientProtocol(mt)


class VPNServerProtocol(VPNProtocol):
    def __init__(self, mtproto: MTProtoCore, tun_writer: Optional[asyncio.StreamWriter] = None):
        super().__init__(mtproto, is_server=True)
        self.tun_writer = tun_writer  # куда отправлять расшифрованные данные (например, в сеть)

    def on_payload(self, data: bytes):
        # Расшифрованные данные от клиента – отправляем в реальную сеть (или TUN)
        if self.tun_writer:
            # асинхронная запись в сеть или TUN
            asyncio.create_task(self._write_to_tun(data))
        else:
            print(f"Server received {len(data)} bytes from client")

    async def _write_to_tun(self, data: bytes):
        self.tun_writer.write(data)
        await self.tun_writer.drain()


# ============================================================
# 4. Установка соединения + DH + маскировка под TLS
# ============================================================

async def perform_handshake(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, role: str):
    """
    Выполняет обмен DH и возвращает auth_key (256 байт).
    Для маскировки сначала отправляется фейковый TLS ClientHello (или ответ сервера).
    """
    if role == "client":
        # 1. Отправляем фейковый TLS ClientHello (пример короткой последовательности)
        fake_tls_client_hello = bytes.fromhex(
            "16030300c5010000c10303" + "00"*32 + "00000000000000000000000000000000"
            "0000000000000000000000000000000020000000130113021303010000"
            "1c0000001200000010000e00000c00000b00000a000100"
        )  # реальный пакет длиннее, но для примера сойдёт
        writer.write(fake_tls_client_hello)
        await writer.drain()

        # 2. DH: генерируем пару, отправляем public_key
        priv, pub, prime = dh_generate_keypair()
        writer.write(struct.pack('!H', len(long_to_bytes(pub))) + long_to_bytes(pub))
        await writer.drain()

        # 3. Читаем серверный public_key
        len_data = await reader.readexactly(2)
        pub_len = struct.unpack('!H', len_data)[0]
        server_pub_data = await reader.readexactly(pub_len)
        server_pub = bytes_to_long(server_pub_data)

        # 4. Вычисляем общий ключ
        auth_key = dh_compute_shared(server_pub, priv, prime)
        return auth_key

    else:  # server
        # 1. Ждём фейковый TLS ClientHello, игнорируем его
        await reader.read(1024)  # упрощённо

        # 2. Читаем клиентский DH public_key
        len_data = await reader.readexactly(2)
        pub_len = struct.unpack('!H', len_data)[0]
        client_pub_data = await reader.readexactly(pub_len)
        client_pub = bytes_to_long(client_pub_data)

        # 3. Генерируем свою DH пару
        priv, pub, prime = dh_generate_keypair()
        writer.write(struct.pack('!H', len(long_to_bytes(pub))) + long_to_bytes(pub))
        await writer.drain()

        # 4. Вычисляем auth_key
        auth_key = dh_compute_shared(client_pub, priv, prime)
        return auth_key


# ============================================================
# 5. Главный запуск (пример клиента и сервера)
# ============================================================

async def run_vpn_server(host='0.0.0.0', port=8443):
    """Запускает сервер VPN, ожидающий подключения клиентов"""
    server = await asyncio.start_server(
        lambda r, w: handle_vpn_connection(r, w, is_server=True),
        host, port
    )
    print(f"VPN Server listening on {host}:{port}")
    async with server:
        await server.serve_forever()

async def run_vpn_client(server_host='127.0.0.1', server_port=8443):
    """Запускает клиента, подключается к серверу и устанавливает защищённый туннель"""
    reader, writer = await asyncio.open_connection(server_host, server_port)
    auth_key = await perform_handshake(reader, writer, "client")
    print("Handshake complete, auth_key established.")

    # Создаём объект MTProto и протокол клиента
    mt = MTProtoCore(auth_key)
    protocol = VPNClientProtocol(mt)

    # Здесь нужно связать protocol с транспортном (asyncio.Protocol требует transport)
    # Упростим: создадим отдельный класс-обёртку для работы с reader/writer
    # Или переделаем протокол на asyncio.Protocol с передачей транспорта.
    # Для краткости я покажу упрощённый вариант: напрямую используем MTProtoCore
    # и отправляем/получаем через writer/reader.

    # Демонстрация: отправка тестового сообщения
    test_payload = b"Hello, VPN!"
    frame = mt.encrypt_frame(test_payload)
    writer.write(struct.pack('<I', len(frame)) + frame)
    await writer.drain()

    # Чтение ответа (примитивное)
    len_buf = await reader.readexactly(4)
    resp_len = struct.unpack('<I', len_buf)[0]
    resp_frame = await reader.readexactly(resp_len)
    plain = mt.decrypt_frame(resp_frame)
    print(f"Received from server: {plain}")

    writer.close()
    await writer.wait_closed()

async def handle_vpn_connection(reader, writer, is_server):
    # Аналогично клиенту, но роль "server"
    auth_key = await perform_handshake(reader, writer, "server")
    print("Server: handshake done")
    mt = MTProtoCore(auth_key)

    # Цикл приёма кадров
    buffer = b''
    while True:
        try:
            len_buf = await reader.readexactly(4)
            length = struct.unpack('<I', len_buf)[0]
            frame = await reader.readexactly(length)
            plain = mt.decrypt_frame(frame)
            print(f"Server received: {plain}")

            # Эхо-ответ (для теста)
            response = mt.encrypt_frame(b"Echo: " + plain)
            writer.write(struct.pack('<I', len(response)) + response)
            await writer.drain()
        except asyncio.IncompleteReadError:
            break
        except Exception as e:
            print(f"Error: {e}")
            break
    writer.close()

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python mtproto_vpn.py [client|server]")
        sys.exit(1)
    mode = sys.argv[1]
    if mode == "server":
        asyncio.run(run_vpn_server())
    elif mode == "client":
        asyncio.run(run_vpn_client())
    else:
        print("Unknown mode")


"""
# Терминал 1 – сервер
python mtproto_vpn.py server

# Терминал 2 – клиент
python mtproto_vpn.py client
import socket
import ssl
import struct
import hashlib

# Функция для создания простого ClientHello (упрощенно)
def create_client_hello(sni: str) -> bytes:
    # Здесь был бы код для генерации полноценного TLS ClientHello.
    # В реальности нужно создать весь пакет по спецификации TLS, 
    # вставив наш маркер (AUTH_MARKER) в поле random или session_id.
    # С помощью сторонней библиотеки, например, `scapy`, это сделать проще.
    packet = b'\x16\x03\x01\x00\xc5'  # TLS Handshake, ClientHello (заглушка)
    # ... [подготовка остальных полей пакета] ...
    # В поле random (32 байта) помещаем наш маркер
    AUTH_MARKER = hashlib.sha256(b"my_super_secret_vpn_key").digest()
    # ... [сборка финального пакета] ...
    return packet

def handle_connection(client_socket, target_host='mail.ru'):
    # Получаем ClientHello от клиента
    client_hello = client_socket.recv(1024)
    
    # Анализируем ClientHello (здесь нужен полноценный парсер TLS)
    # Проверяем, есть ли наш секретный маркер в поле random
    # Это упрощенная проверка, в реальности нужно парсить пакет
    if client_hello.find(hashlib.sha256(b"my_super_secret_vpn_key").digest()) != -1:
        print("Обнаружен свой клиент! Запускаю VPN туннель.")
        # Здесь вступает в дело ваш MTProto VPN код
        # Устанавливаем защищенное соединение с клиентом
        # ... (ваша реализация VPN) ...
        pass
    else:
        print("Чужой запрос! Перенаправляю на", target_host)
        # Перенаправляем запрос на реальный сайт
        # Устанавливаем соединение с целевым хостом
        target_socket = socket.create_connection((target_host, 443))
        target_socket.send(client_hello)
        # И начинаем ретранслировать трафик туда-обратно
        # (Код ретрансляции опущен для простоты)

# Запуск сервера
def run_server(host='0.0.0.0', port=443):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.bind((host, port))
        server_socket.listen(5)
        print(f"Прокси-сервер запущен на {host}:{port}")
        while True:
            client_sock, _ = server_socket.accept()
            handle_connection(client_sock)

import secrets

def generate_secret() -> str:
    'Генерирует 32-символьный шестнадцатеричный Secret.'
    return secrets.token_hex(16)

# Пример использования
my_secret = generate_secret()
print(f"Ваш секрет сервера: {my_secret}")

"""