from port_scanner import get_open_ports

if __name__ == "__main__":
    # Devuelve lista:
    print(get_open_ports("209.216.230.240", [440, 445]))
    print()
    # Devuelve string verbose:
    print(get_open_ports("www.stackoverflow.com", [79, 82], True))

    # Ejemplo tipo FCC:
    # print(get_open_ports("scanme.nmap.org", [20, 80], True))
