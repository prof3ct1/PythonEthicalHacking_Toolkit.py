import os
from cryptography.fernet import Fernet, InvalidToken
from pathlib import Path
from typing import Tuple

#New addition to the encryption script including Pathing for toolkit and Tuple for having multiple items 
def encrypt_file_path(file_path: Path, key_path: Path) -> Tuple[Path, Path]:
    if not file_path.is_file():
        raise FileNotFoundError(f"File not found {file_path}")
    original_data = file_path.read_bytes()
    key = Fernet.generate_key()
    encrypted_data = Fernet(key).encrypt(original_data)
    encrypted_path = file_path.parent / f"{file_path.name}.encrypted"
    encrypted_path.write_bytes(encrypted_data)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_bytes(key)
    os.chmod(key_path, 0o600)
    return encrypted_path, key_path

def decrypt_file_path(encrypted_path: Path, key_path: Path, output_path: Path) -> Path:
    if not encrypted_path.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {encrypted_path}")
    if not key_path.is_file():
        raise FileNotFoundError(f"Key file not found: {key_path}")
    key = key_path.read_bytes()
    decrypted_data = Fernet(key).decrypt(encrypted_path.read_bytes())
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(decrypted_data)
    return output_path

def encrypt_file():
    """Prompt for a file, encrypt its contents, and save the key separately."""
    file_path = input("Enter the path of the file to encrypt: ").strip()
    key_path = input("Enter key file name (press Enter for 'key.key'): ").strip() or "key.key"

    try:
        # Read the original file in binary mode
        with open(file_path, "rb") as file:
            original_data = file.read()

        # Generate a new Fernet key and create a cipher object
        key = Fernet.generate_key()
        cipher = Fernet(key)

        # Encrypt the file data
        encrypted_data = cipher.encrypt(original_data)

        # Save the encrypted content to a new file with .encrypted extension
        encrypted_path = f"{file_path}.encrypted"
        with open(encrypted_path, "wb") as encrypted_file:
            encrypted_file.write(encrypted_data)

        # Save the key to a separate file and restrict permissions (owner read/write)
        with open(key_path, "wb") as key_file:
            key_file.write(key)
        os.chmod(key_path, 0o600)

        print(f"\nSuccess! Encrypted file saved as: {encrypted_path}")
        print(f"Key saved to: {key_path} (keep this file safe!)")

    except FileNotFoundError:
        print(f"\nError: The file '{file_path}' was not found.")
    except PermissionError:
        print("\nError: Permission denied when accessing the file.")
    except Exception as e:
        print(f"\nAn unexpected error occurred: {e}")


def decrypt_file():
    """Prompt for an encrypted file and key, then restore the original content."""
    encrypted_path = input("Enter the path of the file to decrypt: ").strip()
    key_path = input("Enter key file name (press Enter for 'key.key'): ").strip() or "key.key"
    output_path = input("Enter restored file name (press Enter for 'restored.txt'): ").strip() or "restored.txt"

    try:
        # Load the encryption key
        with open(key_path, "rb") as key_file:
            key = key_file.read()

        cipher = Fernet(key)

        # Read the encrypted file
        with open(encrypted_path, "rb") as encrypted_file:
            encrypted_data = encrypted_file.read()

        # Decrypt the data
        decrypted_data = cipher.decrypt(encrypted_data)

        # Write the restored content to a new file
        with open(output_path, "wb") as restored_file:
            restored_file.write(decrypted_data)

        print(f"\nSuccess! File decrypted and saved as: {output_path}")

    except FileNotFoundError as e:
        print(f"\nError: File not found ({e.filename}).")
    except InvalidToken:
        print("\nError: Decryption failed! Wrong key or corrupted encrypted file.")
    except ValueError:
        print("\nError: The key file does not contain a valid Fernet key.")
    except PermissionError:
        print("\nError: Permission denied when accessing the file.")
    except Exception as e:
        print(f"\nAn unexpected error occurred: {e}")


def main():
    """Run the command-line menu loop."""
    while True:
        print("\n=== File Encryptor / Decryptor ===")
        print("1. Encrypt a file")
        print("2. Decrypt a file")
        print("3. Exit")

        choice = input("Choose an option (1, 2, or 3): ").strip()

        if choice == "1":
            encrypt_file()
        elif choice == "2":
            decrypt_file()
        elif choice == "3":
            print("Goodbye!")
            break
        else:
            print("Invalid choice. Please enter 1, 2, or 3.")


if __name__ == "__main__":
    main()
