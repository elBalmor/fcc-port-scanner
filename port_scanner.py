import socket
import ipaddress
import re
from typing import List, Union
from common_ports import ports_and_services

def _is_valid_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False

def _looks_like_ip(s: str) -> bool:
    # Tiene forma de IPv4 (n.n.n.n), no valida rangos 0-255
    return bool(re.fullmatch(r"\d+(?:\.\d+){3}", s))

def _scan_port(ip: str, port: int, timeout: float = 0.5) -> bool:
    """True si el puerto TCP está abierto (SYN -> connect_ex == 0)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, port)) == 0

def get_open_ports(target: str, port_range: List[int], verbose: bool = False) -> Union[List[int], str]:
    """
    target: dominio o IP (v4)
    port_range: [inicio, fin] (incluye ambos)
    verbose: False -> lista de puertos abiertos
             True  -> string con cabecera y tabla
    """
    # 1) Validaciones del destino
    if _looks_like_ip(target) and not _is_valid_ip(target):
        return "Error: Dirección IP no válida"

    original_was_ip = False
    ip = ""
    host_for_header = None  # para mostrar en el header si tenemos reverse DNS

    if _is_valid_ip(target):
        original_was_ip = True
        ip = target
        try:
            host_for_header = socket.gethostbyaddr(ip)[0]  # reverse DNS opcional
        except socket.herror:
            host_for_header = None
    else:
        try:
            ip = socket.gethostbyname(target)  # resolver dominio -> IP
        except socket.gaierror:
            return "Error: nombre de host no válido"

    # 2) Normalizar rango
    if not isinstance(port_range, (list, tuple)) or len(port_range) != 2:
        raise ValueError("port_range debe ser [inicio, fin]")
    start, end = int(min(port_range)), int(max(port_range))
    start = max(1, start)
    end = min(65535, end)

    # 3) Escaneo secuencial TCP connect
    open_ports: List[int] = []
    for port in range(start, end + 1):
        if _scan_port(ip, port):
            open_ports.append(port)

    # 4) Salida
    if not verbose:
        return open_ports

    # Header formateado según reglas del enunciado
    if original_was_ip:
        header = f"Open ports for {host_for_header} ({ip})" if host_for_header else f"Open ports for {ip}"
    else:
        header = f"Open ports for {target} ({ip})"

    lines = [header, "PORT     SERVICE"]
    for p in open_ports:
        service = ports_and_services.get(p, "unknown")
        lines.append(f"{p:<9}{service}")
    return "\n".join(lines)
