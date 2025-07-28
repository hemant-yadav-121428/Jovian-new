import os

def generate_folder_tree(directory, indent=0):
    # Loop through each item in the directory
    for item in os.listdir(directory):
        item_path = os.path.join(directory, item)
        # Check if item is a directory or file
        if os.path.isdir(item_path):
            print('  ' * indent + f"[DIR] {item}")
            # Recursively list the contents of the directory
            generate_folder_tree(item_path, indent + 1)
        else:
            print('  ' * indent + f"[FILE] {item}")

if __name__ == "__main__":
    # Replace with the path of the directory you want to scan
    path = input("Enter the directory path: ")
    if os.path.exists(path) and os.path.isdir(path):
        print(f"Folder Tree for: {path}")
        generate_folder_tree(path)
    else:
        print("Invalid directory path.")
