import tkinter as tk
from tkinter import scrolledtext
from tls_simulator import TLSSimulator

from crypto_utils import (
    create_root_ca, save_key, save_cert, issue_certificate,
    validate_certificate, generate_aes_key, encrypt_message, decrypt_message
)

from tkinter import ttk
import datetime

class App:
    def __init__(self, root):
        self.root = root
        self.root.title("Mini PKI & TLS Simulator")
        self.root.geometry("1000x600")
        self.build_menu()

        # --- Two main panels ---
        left_frame = tk.Frame(root, width=350)
        left_frame.pack(side="left", fill="y", padx=10, pady=10)

        right_frame = tk.Frame(root)
        right_frame.pack(side="right", fill="both", expand=True, padx=10, pady=10)

        # --- Left panel: buttons ---
        button_frame = tk.Frame(left_frame)
        button_frame.pack(pady=5, anchor="w")

        self.ca_button = tk.Button(
            button_frame, text="Generate CA", width=22,
            command=self.generate_ca
        )
        self.ca_button.grid(row=0, column=0, pady=3, sticky="w")

        self.issue_button = tk.Button(
            button_frame, text="Issue Server Certificate", width=22,
            command=self.issue_cert
        )
        self.issue_button.grid(row=1, column=0, pady=3, sticky="w")

        self.validate_button = tk.Button(
            button_frame, text="Validate Certificate", width=22,
            command=self.validate_cert
        )
        self.validate_button.grid(row=2, column=0, pady=3, sticky="w")

        self.tls_button = tk.Button(
            button_frame, text="Simulate TLS Handshake", width=22,
            command=self.simulate_tls
        )
        self.tls_button.grid(row=3, column=0, pady=3, sticky="w")

        # --- Left panel: message entry ---
        message_frame = tk.Frame(left_frame)
        message_frame.pack(pady=10, anchor="w")

        tk.Label(message_frame, text="Message:").pack(anchor="w")
        self.message_entry = tk.Entry(message_frame, width=30)
        self.message_entry.pack(anchor="w", pady=3)

        self.send_button = tk.Button(
            message_frame, text="Send Secure Message", width=22,
            command=self.send_message
        )
        self.send_button.pack(anchor="w", pady=3)

        # --- Left panel: extra actions ---
        extra_frame = tk.Frame(left_frame)
        extra_frame.pack(pady=10, anchor="w")

        self.view_cert_button = tk.Button(
            extra_frame, text="View Certificate Details", width=22,
            command=self.view_certificates
        )
        self.view_cert_button.pack(anchor="w", pady=3)

        self.reset_button = tk.Button(
            extra_frame, text="Reset Simulator", width=22,
            command=self.reset_simulator
        )
        self.reset_button.pack(anchor="w", pady=3)

        # --- Left panel: progress + status ---
        tk.Label(left_frame, text="TLS Handshake Progress", font=("Arial", 10, "bold")).pack(pady=(15, 0), anchor="w")

        self.progress = ttk.Progressbar(left_frame, orient="horizontal", length=300, mode="determinate")
        self.progress.pack(pady=5, anchor="w")

        self.status_label = tk.Label(
            left_frame, text="Certificate Status: Not yet validated",
            font=("Arial", 11, "bold"), fg="blue", wraplength=300, justify="left"
        )
        self.status_label.pack(pady=10, anchor="w")

        # --- Right panel: activity log ---
        tk.Label(right_frame, text="Activity Log", font=("Arial", 11, "bold")).pack(anchor="w")

        self.log_area = scrolledtext.ScrolledText(right_frame, width=70, height=30)
        self.log_area.pack(fill="both", expand=True, pady=5)

    def build_menu(self):
        menubar = tk.Menu(self.root)

        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Reset Simulator", command=self.reset_simulator)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.root.quit)
        menubar.add_cascade(label="File", menu=file_menu)

        tools_menu = tk.Menu(menubar, tearoff=0)
        tools_menu.add_command(label="View Certificate Details", command=self.view_certificates)
        menubar.add_cascade(label="Tools", menu=tools_menu)

        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="About", command=self.show_about)
        menubar.add_cascade(label="Help", menu=help_menu)

        self.root.config(menu=menubar)

    def show_about(self):
        popup = tk.Toplevel(self.root)
        popup.title("About")
        popup.geometry("350x150")

        tk.Label(
            popup,
            text="Mini PKI & TLS Simulator\n\nBuilt with Python + Tkinter\nCryptography II Final Project",
            font=("Arial", 10),
            justify="center"
        ).pack(expand=True)

    def write_log(self, message):
        self.log_area.insert(tk.END, message + "\n")
        self.log_area.see(tk.END)

        with open("logs/activity.log", "a", encoding="utf-8") as f:
            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            f.write(f"[{timestamp}] {message}\n")

    def generate_ca(self):
        self.write_log("Generating Root CA...")

        self.ca_key, self.ca_cert = create_root_ca()

        save_key(self.ca_key, "certs/ca_key.pem")
        save_cert(self.ca_cert, "certs/ca_cert.pem")

        self.write_log("Root CA created and saved.")
        self.write_log(f"CA Subject: {self.ca_cert.subject}")

    def issue_cert(self):
        if not hasattr(self, "ca_cert"):
            self.write_log("You must generate a CA first!")
            return

        self.write_log("Issuing server certificate...")

        self.server_key, self.server_cert = issue_certificate(
            "localhost", self.ca_key, self.ca_cert
        )

        save_key(self.server_key, "certs/server_key.pem")
        save_cert(self.server_cert, "certs/server_cert.pem")

        self.write_log("Server certificate issued and saved.")
        self.write_log(f"Server Subject: {self.server_cert.subject}")
        self.write_log(f"Server Issuer: {self.server_cert.issuer}")

    def validate_cert(self):
        if not hasattr(self, "server_cert"):
            self.write_log("You must issue a server certificate first!")
            return

        is_valid, message = validate_certificate(self.server_cert, self.ca_cert)

        self.write_log("Validating server certificate...")

        if is_valid:
            self.write_log(f"TRUSTED ✓ — {message}")
            self.status_label.config(text="Certificate Status: TRUSTED ✓", fg="green")
        else:
            self.write_log(f"INVALID ✗ — {message}")
            self.status_label.config(text="Certificate Status: INVALID ✗", fg="red")

    def view_certificates(self):
        if not hasattr(self, "server_cert"):
            self.write_log("You must issue a server certificate first!")
            return

        popup = tk.Toplevel(self.root)
        popup.title("Certificate Details")
        popup.geometry("500x400")

        text = scrolledtext.ScrolledText(popup, width=60, height=25)
        text.pack(padx=10, pady=10)

        details = "===== ROOT CA CERTIFICATE =====\n"
        details += f"Subject: {self.ca_cert.subject}\n"
        details += f"Issuer: {self.ca_cert.issuer}\n"
        details += f"Serial Number: {self.ca_cert.serial_number}\n"
        details += f"Valid From: {self.ca_cert.not_valid_before_utc}\n"
        details += f"Valid Until: {self.ca_cert.not_valid_after_utc}\n\n"

        details += "===== SERVER CERTIFICATE =====\n"
        details += f"Subject: {self.server_cert.subject}\n"
        details += f"Issuer: {self.server_cert.issuer}\n"
        details += f"Serial Number: {self.server_cert.serial_number}\n"
        details += f"Valid From: {self.server_cert.not_valid_before_utc}\n"
        details += f"Valid Until: {self.server_cert.not_valid_after_utc}\n"

        text.insert(tk.END, details)
        text.config(state="disabled")  # read-only

    def reset_simulator(self):
        self.log_area.delete("1.0", tk.END)
        self.progress["value"] = 0
        self.status_label.config(text="Certificate Status: Not yet validated", fg="blue")
        self.message_entry.delete(0, tk.END)

        for attr in ("ca_key", "ca_cert", "server_key", "server_cert"):
            if hasattr(self, attr):
                delattr(self, attr)

        self.write_log("Simulator reset. Ready to start again.")

    def simulate_tls(self):
        self.progress["value"] = 0

        simulator = TLSSimulator()
        steps = simulator.run_handshake()

        self.write_log("")
        self.write_log("========== TLS HANDSHAKE ==========")

        self.display_step(steps, 0)

    def display_step(self, steps, index):
        if index >= len(steps):
            self.write_log("====================================")
            return

        self.write_log(steps[index])

        progress_percent = ((index + 1) / len(steps)) * 100
        self.progress["value"] = progress_percent

        self.root.after(800, lambda: self.display_step(steps, index + 1))

    def send_message(self):
        message = self.message_entry.get()

        if message == "":
            self.write_log("Please enter a message first.")
            return

        self.write_log("")
        self.write_log("========== Secure Messaging ==========")
        self.write_log(f"Original Message: {message}")

        aes_key = generate_aes_key()
        self.write_log("AES-256 Session Key Generated.")

        iv, ciphertext = encrypt_message(message, aes_key)
        self.write_log(f"Encrypted (base64): {ciphertext}")

        decrypted = decrypt_message(iv, ciphertext, aes_key)
        self.write_log(f"Decrypted Message: {decrypted}")
        self.write_log("=======================================")


if __name__ == "__main__":
    root = tk.Tk()
    app = App(root)
    root.mainloop()