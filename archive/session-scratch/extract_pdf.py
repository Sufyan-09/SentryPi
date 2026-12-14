import subprocess
import sys

pdf_path = r"C:\Users\User\Downloads\FYP Report SentriPi.pdf"
output = subprocess.run(["pdftotext", pdf_path, "-"], capture_output=True, text=True)

if output.returncode == 0:
    print(output.stdout[:5000])
else:
    print("pdftotext not available, trying alternative...")
    # Try using python's built-in
    try:
        import PyPDF2
        with open(pdf_path, "rb") as f:
            reader = PyPDF2.PdfReader(f)
            print(f"Total pages: {len(reader.pages)}")
            for i in range(min(10, len(reader.pages))):
                text = reader.pages[i].extract_text()
                print(f"--- Page {i+1} ---")
                print(text[:500] if text else "NO TEXT")
    except ImportError:
        print("PyPDF2 not available either")
        # List the first few bytes
        with open(pdf_path, "rb") as f:
            header = f.read(200)
            print(f"PDF header: {header[:100]}")