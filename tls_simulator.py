class TLSSimulator:

    def run_handshake(self):
        steps = [
            "Client -> Server : ClientHello",
            "Server -> Client : ServerHello",
            "Server -> Client : Sending Certificate",
            "Client : Validating Certificate",
            "Certificate Verified",
            "Client : Generating AES-256 Session Key",
            "Client : Encrypting Session Key with Server's RSA Public Key",
            "Server : Decrypting Session Key with RSA Private Key",
            "Secure TLS Channel Established",
        ]
        return steps