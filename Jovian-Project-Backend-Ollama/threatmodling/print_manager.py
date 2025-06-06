class PrintManager:
    """
    A class to manage printing messages to the console with different styles.
 
    Attributes:
        TITLE_STYLE (str): ANSI escape code for title style.
        NORMAL_STYLE (str): ANSI escape code to reset to normal style.
        NAME_STYLE (str): ANSI escape code for name style.
        HIGHLIGHT_STYLE (str): ANSI escape code for highlight style.
        FILE_STYLE (str): ANSI escape code for file style.
        ERROR_STYLE (str): ANSI escape code for error style.
    """
    TITLE_STYLE: str = '\033[1;34m'
    NORMAL_STYLE: str = '\033[0m'
    NAME_STYLE: str = '\033[1;32m'
    HIGHLIGHT_STYLE: str = '\033[1;33m'
    FILE_STYLE: str = '\033[1;33m'
    ERROR_STYLE: str = '\033[1;31m'
 
    @staticmethod
    def print_usage() -> None:
        """
        Prints the usage instructions for the application.
        """
        print(f"{PrintManager.TITLE_STYLE}AI-TM{PrintManager.NORMAL_STYLE}")
        print(f"{PrintManager.HIGHLIGHT_STYLE}Usage:{PrintManager.NORMAL_STYLE} python3 app.py [options] <yaml_file> <project_name>\n")
        print(f"{PrintManager.HIGHLIGHT_STYLE}Options:{PrintManager.NORMAL_STYLE}")
        print("  -h, --help            show this help message and exit")
        print("  --debug               Enable debug logging\n")
        print(f"{PrintManager.HIGHLIGHT_STYLE}Arguments:{PrintManager.NORMAL_STYLE}")
        print("  yaml_file             Path to the YAML file containing the service information.")
        print("  project_name          Name of the project.\n")
        print(f"{PrintManager.HIGHLIGHT_STYLE}Example:{PrintManager.NORMAL_STYLE}")
        print("  python3 app.py sample.yaml 'AI-TM-Project' --debug")
 
    @staticmethod
    def print_progress(file_name: str) -> None:
        """
        Prints a progress message indicating the file being processed.
 
        Args:
            file_name (str): The name of the file being processed.
        """
        print(f"{PrintManager.TITLE_STYLE}Processing: {file_name}{PrintManager.NORMAL_STYLE}")
        print("Generating report... Please wait.")
 
    @staticmethod
    def print_completion() -> None:
        """
        Prints a completion message indicating the report has been successfully generated.
        """
        print(f"\n{PrintManager.NAME_STYLE}Done! The report has been successfully generated.{PrintManager.NORMAL_STYLE}\n")
 
    @staticmethod
    def print_error(message: str) -> None:
        """
        Prints an error message.
 
        Args:
            message (str): The error message to be printed.
        """
        print(f"{PrintManager.ERROR_STYLE}Error:{PrintManager.NORMAL_STYLE} {message}")
