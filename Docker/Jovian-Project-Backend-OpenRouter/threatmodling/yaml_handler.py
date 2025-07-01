import yaml
from utils.config import Config
from datetime import datetime, date
from typing import Any, Dict, Tuple, Union
 
class YAMLDataHandler:
    """
    A class to handle loading, validating, and processing YAML data.
 
    Methods:
        load_and_validate_yaml_file(file_path): Loads and validates a YAML file.
        validate_yaml_data(data): Validates the structure and content of the YAML data.
        convert_dates_to_strings(data): Converts all date objects in the YAML data to strings.
    """
    @staticmethod
    def load_and_validate_yaml_file(file_path: str) -> Tuple[bool, Union[Dict[str, Any], None], str]:
        """
        Loads and validates a YAML file.
 
        Args:
            file_path (str): The path to the YAML file.
 
        Returns:
            tuple: A tuple containing a boolean indicating success or failure, the loaded data or None, and a message.
        """
        try:
            with open(file_path, 'r') as file:
                data: Dict[str, Any] = yaml.safe_load(file)
        except FileNotFoundError:
            Config.logger.error(f"Error: File '{file_path}' not found")
            return False, None, f"Error: File '{file_path}' not found."
        except yaml.YAMLError as e:
            Config.logger.error(f"YAML syntax error in '{file_path}': {e}")
            return False, None, f"YAML syntax error in '{file_path}': {e}"
        
        valid, message = YAMLDataHandler.validate_yaml_data(data)
        if not valid:
            return False, None, message
        
        # Convert all date objects to strings
        data = YAMLDataHandler.convert_dates_to_strings(data)
        
        return True, data, "YAML file is valid."
 
    @staticmethod
    def validate_yaml_data(data: Dict[str, Any]) -> Tuple[bool, str]:
        """
        Validates the structure and content of the YAML data.
 
        Args:
            data (dict): The YAML data to validate.
 
        Returns:
            tuple: A tuple containing a boolean indicating success or failure, and a message.
        """
        required_keys = {
            'Description': {'Name', 'Type', 'Version', 'Date'},
            'Elements': list,
            'Boundaries': list,
            'DataFlow': list
        }
        
        for key, expected in required_keys.items():
            if key not in data:
                Config.logger.error(f"Missing key: '{key}' in YAML data.")
                return False, f"Missing key: '{key}' in YAML data."
            if isinstance(expected, set) and not expected.issubset(data[key].keys()):
                Config.logger.error(f"Missing keys in '{key}': {expected - data[key].keys()}")
                return False, f"Missing keys in '{key}': {expected - data[key].keys()}"
            if isinstance(expected, type) and not isinstance(data[key], expected):
                Config.logger.error(f"'{key}' should be of type {expected.__name__}.")
                return False, f"'{key}' should be of type {expected.__name__}."
            if key == 'Description' and 'Date' in data[key]:
                date_value = data[key]['Date']
                print(f"Debug: 'Date' value is {date_value} of type {type(date_value)}")  # Debug logging
                if isinstance(date_value, (datetime, date)):
                    date_value = date_value.strftime('%Y-%m-%d')
                elif not isinstance(date_value, str):
                    Config.logger.error(f"'Date' in 'Description' should be a string, datetime, or date object.")
                    return False, f"'Date' in 'Description' should be a string, datetime, or date object."
                try:
                    datetime.strptime(date_value, '%Y-%m-%d')
                except ValueError:
                    Config.logger.error(f"'Date' in 'Description' is not in the correct format (YYYY-MM-DD).")
                    return False, f"'Date' in 'Description' is not in the correct format (YYYY-MM-DD)."
        
        return True, "YAML data is valid."
 
    @staticmethod
    def convert_dates_to_strings(data: Union[Dict[str, Any], list, datetime, date]) -> Union[Dict[str, Any], list, str]:
        """
        Converts all date objects in the YAML data to strings.
 
        Args:
            data (dict or list or datetime or date): The YAML data to process.
 
        Returns:
            dict or list or str: The processed YAML data with date objects converted to strings.
        """
        if isinstance(data, dict):
            return {k: YAMLDataHandler.convert_dates_to_strings(v) for k, v in data.items()}
        elif isinstance(data, list):
            return [YAMLDataHandler.convert_dates_to_strings(item) for item in data]
        elif isinstance(data, (datetime, date)):
            return data.strftime('%Y-%m-%d')
        else:
            return data
