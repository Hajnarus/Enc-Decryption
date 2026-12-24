import os
import io
import zipfile
import secrets
import string

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag


def create_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000
    )
    return kdf.derive(password.encode())

def generate_password():
    symbols = string.ascii_letters + string.digits + "!@#$%"
    password = ""

    for i in range(16):
        password += secrets.choice(symbols)

    print("Ваш пароль:", password)

def encrypt_file():
    file_path = input("Введите путь к файлу: ")

    if not os.path.isfile(file_path):
        print("Файл не найден.")
        return

    password = input("Придумайте пароль: ")
    print("Пароль получен.")
    print("Начинаю создание архива...")

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(file_path, os.path.basename(file_path))
    zip_data = buffer.getvalue()

    salt = secrets.token_bytes(16)
    key = create_key(password, salt)

    nonce = secrets.token_bytes(12)
    aes = AESGCM(key)
    encrypted_data = aes.encrypt(nonce, zip_data, None)
    output_path = file_path + ".enc"

    with open(output_path, "wb") as file:
        file.write(salt + nonce + encrypted_data)

    print("Файл успешно зашифрован.")
    print("Результат:", output_path)


def decrypt_file():
    file_path = input("Введите путь к зашифрованному файлу: ")

    if not os.path.isfile(file_path):
        print("Файл не найден.")
        return

    password = input("Введите пароль: ")

    with open(file_path, "rb") as file:
        data = file.read()

    if len(data) < 28:
        print("Некорректный файл.")
        return

    salt = data[:16]
    nonce = data[16:28]
    encrypted_data = data[28:]
    key = create_key(password, salt)
    aes = AESGCM(key)

    try:
        zip_data = aes.decrypt(nonce, encrypted_data, None)
        with zipfile.ZipFile(io.BytesIO(zip_data), "r") as archive:
            names = archive.namelist()

            if len(names) != 1:
                print("Некорректный архив.")
                return

            file_name = os.path.basename(names[0])
            output_path = input("Куда сохранить файл? ")

            if not output_path:
                output_path = file_name

            if os.path.abspath(output_path) == os.path.abspath(file_path):
                print("Нельзя перезаписывать исходный файл.")
                return

            with open(output_path, "wb") as output:
                output.write(archive.read(names[0]))

        print("Файл успешно расшифрован!")
        print("Результат:", output_path)

    except InvalidTag:
        print("Ошибка! Неправильный пароль или данные повреждены.")

    except zipfile.BadZipFile:
        print("Ошибка! Архив повреждён.")

while True:
    print("\n=== SECURE ARCHIVE ===")
    print("1. Сгенерировать пароль")
    print("2. Зашифровать файл")
    print("3. Расшифровать файл")
    print("4. Выход")

    choice = input("Выберите действие: ")

    if choice == "1":
        generate_password()

    elif choice == "2":
        encrypt_file()

    elif choice == "3":
        decrypt_file()

    elif choice == "4":
        print("Завершение программы.")
        break

    else:
        print("Неверный выбор!")
