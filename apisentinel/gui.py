"""VibeSecOps-style desktop interface for APISentinel."""
import json
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
from .audit import audit


BG="#111827"; PANEL="#1f2937"; ACCENT="#22d3c5"; TEXT="#f8fafc"; MUTED="#9ca3af"

def main():
    root=tk.Tk(); root.title("APISentinel | Security review"); root.geometry("900x620"); root.configure(bg=BG)
    tk.Label(root,text="APISentinel",font=("Segoe UI",22,"bold"),fg=TEXT,bg=BG).pack(anchor="w",padx=24,pady=(22,2))
    tk.Label(root,text="OpenAPI security audit",font=("Segoe UI",11),fg=MUTED,bg=BG).pack(anchor="w",padx=25)
    bar=tk.Frame(root,bg=BG); bar.pack(fill="x",padx=24,pady=18)
    path=tk.StringVar()
    tk.Entry(bar,textvariable=path,bg=PANEL,fg=TEXT,insertbackground=TEXT,relief="flat").pack(side="left",fill="x",expand=True,ipady=9)
    def choose():
        value=filedialog.askopenfilename(filetypes=[("JSON files","*.json"),("All files","*.*")])
        if value: path.set(value)
    tk.Button(bar,text="Choose OpenAPI file",command=choose,bg=ACCENT,fg="#062b2b",relief="flat",font=("Segoe UI",10,"bold")).pack(side="left",padx=(10,0),ipady=7)
    output=scrolledtext.ScrolledText(root,bg=PANEL,fg=TEXT,insertbackground=TEXT,relief="flat",font=("Consolas",10))
    output.pack(fill="both",expand=True,padx=24,pady=(0,24))
    def run():
        try:
            with open(path.get(),encoding="utf-8") as handle: doc=json.load(handle)
            findings=audit(doc)
            output.delete("1.0","end")
            output.insert("end",json.dumps({"findings":[f.to_dict() for f in findings],"count":len(findings)},indent=2))
        except Exception as exc: messagebox.showerror("Audit failed",str(exc))
    tk.Button(root,text="Run security audit",command=run,bg=ACCENT,fg="#062b2b",relief="flat",font=("Segoe UI",11,"bold")).pack(pady=(0,18),ipadx=14,ipady=8)
    root.mainloop()

if __name__=="__main__": main()
