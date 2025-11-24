from flask import Flask, render_template, request, jsonify
from icoextract import IconExtractor
import pefile
import hashlib
import requests
import os
import math
import tempfile
import base64

app = Flask(__name__)

VT_API_KEY = '9fbdcdbd49c3e9ee96752716852af1768bcb4582dd657ee7f169b53457b85270'

# DATABASE IMPORT BERBAHAYA
SUSPICIOUS_IMPORTS = {
    'kernel32.dll': {
        'CreateRemoteThread': {'level': 'High', 'desc': 'Mencoba menyisipkan kode ke proses lain (Code Injection)'},
        'WriteProcessMemory': {'level': 'High', 'desc': 'Menulis data ke memori proses lain'},
        'IsDebuggerPresent': {'level': 'Medium', 'desc': 'Mengecek apakah program sedang dianalisis (Anti-Debugging)'},
        'LoadLibraryA': {'level': 'Medium', 'desc': 'Memuat DLL tambahan secara dinamis'},
        'VirtualAllocEx': {'level': 'High', 'desc': 'Alokasi memori di proses asing'},
        'GetProcAddress': {'level': 'Low', 'desc': 'Mendapatkan alamat fungsi secara dinamis'},
        'WinExec': {'level': 'Medium', 'desc': 'Menjalankan program eksternal'}
    },
    'advapi32.dll': {
        'RegCreateKey': {'level': 'Medium', 'desc': 'Membuat entry registry baru (Persistence)'},
        'RegSetValue': {'level': 'Medium', 'desc': 'Mengubah nilai registry'},
        'CryptDecrypt': {'level': 'Low', 'desc': 'Mendekripsi data'}
    },
    'ws2_32.dll': {
        'socket': {'level': 'High', 'desc': 'Membuka koneksi jaringan'},
        'connect': {'level': 'High', 'desc': 'Menghubungi server luar (C2 Server)'},
        'send': {'level': 'High', 'desc': 'Mengirim data keluar'},
        'recv': {'level': 'High', 'desc': 'Menerima perintah dari luar'}
    },
    'wininet.dll': {
        'InternetOpenA': {'level': 'High', 'desc': 'Membuka akses internet'},
        'InternetReadFile': {'level': 'High', 'desc': 'Mengunduh file dari internet'}
    },
    'urlmon.dll': {
        'URLDownloadToFile': {'level': 'High', 'desc': 'Mengunduh file ke disk'}
    },
    'user32.dll': {
        'SetWindowsHookEx': {'level': 'High', 'desc': 'Merekam input keyboard (Keylogger)'},
        'GetAsyncKeyState': {'level': 'High', 'desc': 'Mendeteksi penekanan tombol'}
    },
    'shell32.dll': {
        'ShellExecute': {'level': 'Medium', 'desc': 'Mengeksekusi file atau perintah shell'}
    }
}

def calculate_entropy(data):
    if not data: return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(bytes([x]))) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze():
    if 'file' not in request.files:
        return jsonify({'error': 'Tidak ada file diunggah'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'Nama file kosong'}), 400

    # 1. Simpan file ke temporary disk
    with tempfile.NamedTemporaryFile(delete=False) as temp:
        file.save(temp.name)
        temp_path = temp.name

    pe = None
    try:
        # 2. BACA KONTEN KE RAM (PENTING: Agar file disk tidak terkunci oleh pefile)
        with open(temp_path, 'rb') as f:
            file_content = f.read()
        
        # Hitung Hash dari RAM
        sha256_hash = hashlib.sha256(file_content).hexdigest()
        vt_result = check_virustotal(sha256_hash)
        
        # 3. EKSTRAK ICON (Butuh file path disk)
        icon_b64 = None
        try:
            extractor = IconExtractor(temp_path)
            with tempfile.NamedTemporaryFile(suffix='.ico', delete=False) as icon_temp:
                extractor.export_icon(icon_temp.name)
                icon_temp_path = icon_temp.name
            
            with open(icon_temp_path, "rb") as icon_file:
                icon_data = icon_file.read()
                icon_b64 = base64.b64encode(icon_data).decode('utf-8')
            
            try: os.unlink(icon_temp_path) # Hapus file temp icon
            except: pass
        except Exception:
            icon_b64 = None

        # 4. ANALISIS PE (Gunakan data dari RAM, bukan Path!)
        # Ini mencegah error [WinError 32] karena pefile tidak mengunci file disk
        pe = pefile.PE(data=file_content)
        
        sections = []
        for section in pe.sections:
            entropy = calculate_entropy(section.get_data())
            sections.append({
                'name': section.Name.decode('utf-8', 'ignore').strip('\x00'),
                'virtual_size': section.Misc_VirtualSize,
                'raw_size': section.SizeOfRawData,
                'entropy': round(entropy, 4)
            })

        imports = []
        risk_score = 0
        findings = []

        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode('utf-8', 'ignore').lower()
                funcs = []
                for imp in entry.imports:
                    func_name = imp.name.decode('utf-8', 'ignore') if imp.name else f"Ordinal {imp.ordinal}"
                    funcs.append(func_name)
                    
                    if dll_name in SUSPICIOUS_IMPORTS and func_name in SUSPICIOUS_IMPORTS[dll_name]:
                        info = SUSPICIOUS_IMPORTS[dll_name][func_name]
                        score_add = 10
                        if info['level'] == 'Medium': score_add = 5
                        if info['level'] == 'Low': score_add = 2
                        risk_score += score_add

                        findings.append({
                            'severity': info['level'],
                            'title': f"Import Fungsi: {func_name}",
                            'description': f"File mengimpor fungsi <b>{func_name}</b> dari <b>{dll_name}</b>",
                            'explanation': info['desc'],
                            'reasoning': f"Level <b>{info['level']}</b> diberikan karena fungsi ini memiliki kapabilitas {info['desc'].lower()}"
                        })
                imports.append({'name': dll_name, 'functions': funcs})

        for s in sections:
            if s['entropy'] > 7.2:
                risk_score += 15
                findings.append({
                    'severity': 'High',
                    'title': 'Entropi Tinggi',
                    'description': f"Section <b>{s['name']}</b> memiliki entropi {s['entropy']}.",
                    'explanation': "Data sangat acak (kemungkinan terenkripsi/packed).",
                    'reasoning': "Entropi > 7.2 sering menandakan adanya packer seperti UPX."
                })

        risk_level = "Rendah"
        if risk_score > 40: risk_level = "Tinggi"
        elif risk_score > 15: risk_level = "Sedang"

        response_data = {
            'filename': file.filename,
            'filesize': len(file_content),
            'icon_b64': icon_b64,
            'vt_stats': vt_result,
            'risk_score': risk_score,
            'risk_level': risk_level,
            'findings': findings,
            'headers': {
                'Magic': hex(pe.DOS_HEADER.e_magic),
                'Machine': hex(pe.FILE_HEADER.Machine),
                'Characteristics': hex(pe.FILE_HEADER.Characteristics),
                'EntryPoint': hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                'ImageBase': hex(pe.OPTIONAL_HEADER.ImageBase)
            },
            'sections': sections,
            'imports': imports,
            'ml_features': {
                'Machine': pe.FILE_HEADER.Machine,
                'SizeOfOptionalHeader': pe.FILE_HEADER.SizeOfOptionalHeader,
                'Characteristics': pe.FILE_HEADER.Characteristics
            }
        }
        
        # Tutup PE object manual
        pe.close()
        pe = None

        return jsonify(response_data)

    except Exception as e:
        return jsonify({'error': str(e)}), 500
    
    finally:
        # 5. CLEANUP (Pastikan file dihapus apapun yang terjadi)
        if pe:
            pe.close()
        if os.path.exists(temp_path):
            try:
                os.unlink(temp_path)
            except PermissionError:
                pass # Jika masih gagal, biarkan saja (akan dibersihkan OS nanti)

def check_virustotal(file_hash):
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            return response.json().get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
    except:
        pass
    return None

if __name__ == '__main__':
    app.run(debug=True, port=5000)