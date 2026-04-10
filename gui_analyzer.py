import tkinter as tk
from tkinter.scrolledtext import ScrolledText
from tkinter import filedialog
from scapy.all import sniff, Raw
import threading

# ---------------- CONFIG ----------------
INTERFACE = r"\Device\NPF_{8A8F4AE9-3D25-467B-85AB-D9C719976C33}"
KEYWORDS = ["username", "user", "login", "password", "pass", "pwd"]

sniffing = False
stop_sniff = False

# ---------------- DETECTION ----------------
def detect_credentials(payload):
    lines = payload.split("\n")
    if len(lines) > 0:
        request_line = lines[0].lower()
        for keyword in KEYWORDS:
            if keyword in request_line:
                return True
    return False

# ---------------- PACKET PROCESSING ----------------
def process_packet(packet):
    global stop_sniff

    if stop_sniff:
        return True  # stops sniff()

    if packet.haslayer(Raw):
        try:
            payload = packet[Raw].load.decode(errors="ignore")

            if "GET" in payload or "POST" in payload:

                current_filter = filter_var.get()

                if current_filter == "CREDS":
                    if detect_credentials(payload):
                        output_box.insert(tk.END, "\n🚨 [CREDENTIAL DETECTED]\n", "alert")
                        output_box.insert(tk.END, payload + "\n")

                elif current_filter == "HTTP":
                    if not detect_credentials(payload):
                        output_box.insert(tk.END, "\n[HTTP DATA]\n")
                        output_box.insert(tk.END, payload + "\n")

                else:
                    if detect_credentials(payload):
                        output_box.insert(tk.END, "\n🚨 [CREDENTIAL DETECTED]\n", "alert")
                    else:
                        output_box.insert(tk.END, "\n[HTTP DATA]\n")

                    output_box.insert(tk.END, payload + "\n")

                output_box.insert(tk.END, "=" * 60 + "\n")
                output_box.see(tk.END)

        except:
            pass

# ---------------- SNIFFING ----------------
def sniff_packets():
    sniff(iface=INTERFACE, prn=process_packet, store=False)

# ---------------- CONTROLS ----------------
def start_sniffing():
    global sniffing, stop_sniff
    if not sniffing:
        sniffing = True
        stop_sniff = False
        output_box.delete(1.0, tk.END)
        thread = threading.Thread(target=sniff_packets, daemon=True)
        thread.start()
        output_box.insert(tk.END, "Sniffing started...\n")

def stop_sniffing():
    global sniffing, stop_sniff
    sniffing = False
    stop_sniff = True
    output_box.insert(tk.END, "\nSniffing stopped.\n")

# ---------------- SEARCH ----------------
def search_text():
    keyword = search_entry.get()
    output_box.tag_remove("highlight", "1.0", tk.END)

    if keyword:
        start_pos = "1.0"
        while True:
            start_pos = output_box.search(keyword, start_pos, stopindex=tk.END)
            if not start_pos:
                break

            end_pos = f"{start_pos}+{len(keyword)}c"
            output_box.tag_add("highlight", start_pos, end_pos)
            start_pos = end_pos

# ---------------- SAVE LOG ----------------
def save_logs():
    file_path = filedialog.asksaveasfilename(defaultextension=".txt")
    if file_path:
        with open(file_path, "w") as f:
            f.write(output_box.get("1.0", tk.END))

# ---------------- DARK MODE ----------------
dark_mode = False

def toggle_dark_mode():
    global dark_mode
    dark_mode = not dark_mode

    if dark_mode:
        window.configure(bg="black")
        output_box.configure(bg="black", fg="white", insertbackground="white")
    else:
        window.configure(bg="SystemButtonFace")
        output_box.configure(bg="white", fg="black")

# ---------------- GUI ----------------
window = tk.Tk()
window.title("Mini Wireshark - Security Analyzer")
window.geometry("950x650")

label = tk.Label(window, text="Network Security Analyzer", font=("Arial", 16))
label.pack(pady=10)

# FILTER
filter_var = tk.StringVar(value="ALL")

filter_frame = tk.Frame(window)
filter_frame.pack()

tk.Label(filter_frame, text="Filter:").pack(side=tk.LEFT)

tk.Radiobutton(filter_frame, text="All", variable=filter_var, value="ALL").pack(side=tk.LEFT)
tk.Radiobutton(filter_frame, text="HTTP Only", variable=filter_var, value="HTTP").pack(side=tk.LEFT)
tk.Radiobutton(filter_frame, text="Credentials", variable=filter_var, value="CREDS").pack(side=tk.LEFT)

# SEARCH
search_frame = tk.Frame(window)
search_frame.pack(pady=5)

tk.Label(search_frame, text="Search:").pack(side=tk.LEFT)

search_entry = tk.Entry(search_frame, width=30)
search_entry.pack(side=tk.LEFT, padx=5)

search_button = tk.Button(search_frame, text="Find", command=search_text)
search_button.pack(side=tk.LEFT)

# BUTTONS
button_frame = tk.Frame(window)
button_frame.pack(pady=5)

tk.Button(button_frame, text="Start Sniffing", command=start_sniffing, width=18).pack(side=tk.LEFT, padx=5)
tk.Button(button_frame, text="Stop Sniffing", command=stop_sniffing, width=18).pack(side=tk.LEFT, padx=5)
tk.Button(button_frame, text="Save Logs", command=save_logs, width=18).pack(side=tk.LEFT, padx=5)
tk.Button(button_frame, text="Toggle Dark Mode", command=toggle_dark_mode, width=18).pack(side=tk.LEFT, padx=5)

# OUTPUT
output_box = ScrolledText(window, width=110, height=30)
output_box.pack(pady=10)

output_box.tag_config("alert", foreground="red")
output_box.tag_config("highlight", background="yellow")

window.mainloop()