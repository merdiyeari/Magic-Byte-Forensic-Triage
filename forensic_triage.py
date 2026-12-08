import os
import hashlib
import json
from datetime import datetime

TARGET_DIR = "sample_carved_files"
OUTPUT_REPORT = "forensic_triage_report.json"

# Yaygın dosya imzaları (Magic Numbers - Hex formatında)
MAGIC_SIGNATURES = {
    "FFD8FF": ("JPEG Image", [".jpg", ".jpeg"]),
    "89504E470D0A1A0A": ("PNG Image", [".png"]),
    "25504446": ("PDF Document", [".pdf"]),
    "504B0304": ("ZIP / Office OpenXML (DOCX/XLSX/PPTX)", [".zip", ".docx", ".xlsx", ".pptx"]),
    "4D5A": ("Windows Executable (PE/EXE/DLL)", [".exe", ".dll"]),
    "494433": ("MP3 Audio", [".mp3"]),
}

def create_sample_evidence(folder_path):
    """Test için örnek adli kalıntı ve uzantı sahteciliği dosyaları oluşturur."""
    os.makedirs(folder_path, exist_ok=True)
    samples = {
        "carved_001.bin": bytes.fromhex("255044462D312E350A25E2E3CFD3"),       # Uzantısız/bilinmeyen PDF
        "invoice_doc.pdf": bytes.fromhex("4D5A90000300000004000000FFFF"),      # PDF gibi gizlenmiş EXE (Spoofing!)
        "evidence_img.jpg": bytes.fromhex("FFD8FFE000104A46494600010101"),     # Gerçek JPEG
        "recovered_004.dat": bytes.fromhex("89504E470D0A1A0A0000000D49484452"), # Kurtarılmış PNG
    }
    for filename, content in samples.items():
        file_path = os.path.join(folder_path, filename)
        if not os.path.exists(file_path):
            with open(file_path, "wb") as f:
                f.write(content)

def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def identify_magic_byte(file_path):
    with open(file_path, "rb") as f:
        header_hex = f.read(16).hex().upper()
    for signature, (file_type, valid_exts) in MAGIC_SIGNATURES.items():
        if header_hex.startswith(signature):
            return file_type, valid_exts, header_hex[:16]
    return "Unknown Binary", [], header_hex[:16]

def run_triage(folder_path, report_file):
    create_sample_evidence(folder_path)
    report_data = {
        "scan_timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target_directory": folder_path,
        "total_files_analyzed": 0,
        "spoofing_alerts": 0,
        "files": []
    }

    print("\n--- AUTOMATED FORENSIC TRIAGE & MAGIC BYTE ANALYSIS ---")
    for filename in sorted(os.listdir(folder_path)):
        file_path = os.path.join(folder_path, filename)
        if not os.path.isfile(file_path):
            continue

        ext = os.path.splitext(filename)[1].lower()
        detected_type, valid_exts, header_hex = identify_magic_byte(file_path)
        sha256_val = calculate_sha256(file_path)
        file_size = os.path.getsize(file_path)

        # Uzantı sahteciliği kontrolü (bilinen bir uzantı varsa ama imza uyuşmuyorsa)
        spoof_alert = False
        if valid_exts and ext not in [".bin", ".dat", ""] and ext not in valid_exts:
            spoof_alert = True
            report_data["spoofing_alerts"] += 1

        status_flag = "[ALERT: EXTENSION SPOOFING]" if spoof_alert else "[OK]"
        print(f"{status_flag} {filename:<18} | Magic: {header_hex:<16} | Detected: {detected_type}")

        report_data["files"].append({
            "filename": filename,
            "declared_extension": ext,
            "detected_file_type": detected_type,
            "header_hex_preview": header_hex,
            "extension_spoofing_detected": spoof_alert,
            "size_bytes": file_size,
            "sha256": sha256_val
        })
        report_data["total_files_analyzed"] += 1

    with open(report_file, "w", encoding="utf-8") as jf:
        json.dump(report_data, jf, indent=4, ensure_ascii=False)

    print(f"\n[+] Triage complete. {report_data['spoofing_alerts']} spoofing alert(s) found.")
    print(f"[+] Forensic JSON report saved to: {report_file}")

if __name__ == "__main__":
    run_triage(TARGET_DIR, OUTPUT_REPORT)