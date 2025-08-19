import requests

API_URL = "http://localhost:8000/scan"
file_path = "D:\\Project\\Jovian Project\\Docker\\SCA\\uploads\\3ee77315-d022-40c5-9a86-5474d3bf50fb_512a8e01-3268-4dbb-a7dc-df9a971abde4_Vulnerable-Dependencies.csproj"  # Change this to your file

with open(file_path, "rb") as f:
    files = {"file": (file_path, f, "application/octet-stream")}
    response = requests.post(API_URL, files=files)

print("Status code:", response.status_code)
print("Response:", response.json())
