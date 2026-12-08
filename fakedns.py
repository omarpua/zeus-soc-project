import socket, struct
IP = socket.inet_aton("10.10.10.10")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.10.10.10", 53))
print("Fake DNS listening on 10.10.10.10:53")
while True:
    data, addr = s.recvfrom(512)
    i = 12
    while data[i] != 0:
        i += data[i] + 1
    name = ".".join(
        data[13:i].decode(errors="ignore").replace("\x03", ".").split("\x00")
    )
    qtype = struct.unpack(">H", data[i+1:i+3])[0]
    question = data[12:i+5]
    answers = 1 if qtype == 1 else 0
    resp = data[:2] + b"\x81\x80" + data[4:6] + struct.pack(">H", answers) + b"\x00\x00\x00\x00" + question
    if answers:
        resp += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + IP
    s.sendto(resp, addr)
    print(addr[0], "asked for type", qtype)
