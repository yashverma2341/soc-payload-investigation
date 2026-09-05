import paramiko
from config import ENDPOINT, REMOTE_USER, SSH_KEY_PATH

def get_ssh_client():
    key = paramiko.Ed25519Key.from_private_key_file(SSH_KEY_PATH)

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(hostname=ENDPOINT, username=REMOTE_USER, pkey=key)

    return client

def run_remote_command(client, command):
    stdin, stdout, stderr = client.exec_command(command)
    output = stdout.read().decode().strip()
    error = stderr.read().decode().strip()
    return output, error


def get_file_hash(client, filepath):
    output, error = run_remote_command(client, f"sha256sum '{filepath}'")
    if error or not output:
        return None
    return output.split()[0]


def get_file_type(client, filepath):
    output, _ = run_remote_command(client, f"file '{filepath}'")
    return output


def get_file_metadata(client, filepath):
    output, _ = run_remote_command(client, f"stat -c '%A %U %G %s bytes' '{filepath}'")
    return output


def get_file_content(client, filepath):
    output, error = run_remote_command(client, f"cat '{filepath}'")
    if error:
        return None
    return output

if __name__ == "__main__":
    client = get_ssh_client()
    stdin, stdout, stderr = client.exec_command("hostname")
    output = stdout.read().decode().strip()
    print("Connected. Remote hostname:", output)
    client.close()

if __name__ == "__main__":
    client = get_ssh_client()

    remote_file = "/tmp/scenario-c.sh"

    print("Hash:", get_file_hash(client, remote_file))
    print("Type:", get_file_type(client, remote_file))
    print("Metadata:", get_file_metadata(client, remote_file))
    print("Content:")
    print(get_file_content(client, remote_file))

    client.close()
