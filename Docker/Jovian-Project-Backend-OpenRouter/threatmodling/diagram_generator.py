import yaml
import json
import subprocess
import os
from utils.config import Config
 
def scan_icons_directory(icon_dir):
    """
    Scans the given directory for .puml files and returns a dictionary mapping
    the icon name (without .puml extension) to the full file path.
    """
    icon_mapping = {}
    for root, _, files in os.walk(icon_dir):  # Use icon_dir instead of directory
        for file in files:
            if file.endswith('.puml'):
                icon_name = os.path.splitext(file)[0].lower()
                icon_mapping[icon_name] = os.path.join(root, file)
    return icon_mapping
 
# Read the input YAML file
def read_yaml(file_path):
    """
    Reads a YAML file and returns its contents.
 
    Args:
        file_path (str): The path to the YAML file.
 
    Returns:
        tuple: A tuple containing a boolean indicating success or failure, and the loaded data or an error message.
    """
    try:
        with open(file_path, 'r') as file:
            data = yaml.safe_load(file)
            Config.logger.debug(f"YAML file contents: {data}")
            return True, data
    except FileNotFoundError:
        Config.logger.error(f"Error: YAML file not found - {file_path}")
        return False, f"Error: YAML file not found - {file_path}"
    except yaml.YAMLError as e:
        Config.logger.error(f"Error parsing YAML file: {str(e)}")
        return False, f"Error parsing YAML file: {str(e)}"
    except Exception as e:
        Config.logger.error(f"Unexpected error: {str(e)}")
        return False, f"Unexpected error: {str(e)}"
 
# Read the input JSON file
def read_json(file_path):
    try:
        with open(file_path, 'r') as file:
            return json.load(file)
    except FileNotFoundError:
        Config.logger.error(f"Error: JSON file not found - {file_path}")
        return False, f"Error: JSON file not found - {file_path}"
    except json.JSONDecodeError as e:
        Config.logger.error(f"Error decoding JSON contents: {str(e)}")
        return False, f"Error decoding JSON contents: {str(e)}"
    except Exception as e:
        Config.logger.error(f"Unexpected error: {str(e)}")
        return False, f"Unexpected error: {str(e)}"
 
def escape_quotes(text):
    return text.replace('"', '\\"')
 
def generate_plantuml_code(data, threat_data, include_threats=False):
    """
    Generates PlantUML code for a data flow diagram.
 
    Args:
        data (dict): The YAML data.
        threat_data (dict): The threat data.
        include_threats (bool): Whether to include threats in the diagram.
 
    Returns:
        tuple: A tuple containing a boolean indicating success or failure, and the generated PlantUML code or an error message.
    """
    try:
        Config.logger.debug(f"Keys in YAML data: {list(data.keys())}")
        if 'DataFlow' not in data:
            Config.logger.warning("DataFlow section is missing in the YAML file")
            return False, "DataFlow section is missing in the YAML file"
 
        Config.logger.debug(f"DataFlow contents: {data['DataFlow']}")
 
        lines = [] 
        data_flow = data.get('DataFlow', [])
        title = data.get('Description', {}).get('Name', 'Untitled_Diagram')
        lines.append(f"@startuml")
        lines.append(f"!include {os.path.relpath(Config.C4_CONTAINER_PATH, Config.DIAGRAM_OUTPUT_DIR)}")
        lines.append(f"!include {os.path.relpath(Config.STRIDE_PATH, Config.DIAGRAM_OUTPUT_DIR)}")
        lines.append("")
 
        # Scan the icons directory and create a mapping
        icon_mapping = scan_icons_directory(Config.ICON_DIR)
 
        required_icons = set()
        elements = {element['id']: element for element in data.get('Elements', [])}
        for element in elements.values():
            icon = element.get('Icon', '').lower()
            if icon:
                required_icons.add(icon)
 
        # Include only the necessary icon files
        for icon in required_icons:
            if icon in icon_mapping:
                lines.append(f"!include {os.path.relpath(icon_mapping[icon], Config.DIAGRAM_OUTPUT_DIR)}")
        lines.append("")
        boundaries = data.get('Boundaries', [])
        
        for boundary in boundaries:
            boundary_id = boundary["id"].replace('-', '_')
            boundary_name = boundary["id"].replace('-', ' ')
            lines.append(f'System_Boundary({boundary_id}, "{boundary_name}") {{')
            for element_id in boundary['Elements']:
                element = elements[element_id]
                element_id = element['id'].replace('-', '_')
                element_type = element.get('Type', '')  # Default to empty string if 'Type' is not specified
                icon = element.get('Icon', '').lower()  # Use lower case for matching
                if icon and icon in icon_mapping:
                    sprite = f"$sprite={icon}"
                else:
                    sprite = None  # Use None to indicate no sprite
                if element_type == 'Person':
                    lines.append(f'    Person({element_id}, "{element["Name"]}", "")')
                elif element_type == 'Database':
                    if sprite:
                        lines.append(f'    ContainerDb({element_id}, "{element["Name"]}", "", {sprite})')
                    else:
                        lines.append(f'    ContainerDb({element_id}, "{element["Name"]}", "")')
                else:
                    if sprite:
                        lines.append(f'    Container({element_id}, "{element["Name"]}", "{element_type}", {sprite})')
                    else:
                        lines.append(f'    Container({element_id}, "{element["Name"]}", "{element_type}")')
            lines.append('}')
        lines.append("")
 
        lines.append("SHOW_LEGEND()")
        
        for interaction in data_flow:
            from_participant = interaction['from'].replace('-', '_')
            to_participant = interaction['to'].replace('-', '_')
            protocol = interaction.get('Protocol', 'N/A')
            lines.append(f'Rel({from_participant}, {to_participant}, "{protocol}")')
        
        lines.append("")
        lines.append("@enduml")
        
        return True, "\n".join(lines)
    except Exception as e:
        Config.logger.error(f"Error generating PlantUML code: {str(e)}")
        return False, f"Error generating PlantUML code: {str(e)}"
 
# Generate the PlantUML code for diagram generation
def generate_simple_plantuml_code(data):
    """
    Generates simple PlantUML code for a sequence diagram.
 
    Args:
        data (dict): The YAML data.
 
    Returns:
        tuple: A tuple containing a boolean indicating success or failure, and the generated PlantUML code or an error message.
    """
    try:
        if 'DataFlow' not in data:
            Config.logger.warning("DataFlow section is missing in the YAML file")
            return False, "DataFlow section is missing in the YAML file"
 
        lines = []
        data_flow = data.get('DataFlow', [])
        title = data.get('Description', {}).get('Name', 'Untitled_Simple_Diagram')
        
        lines.append(f"@startuml")
        lines.append("skinparam {")
        lines.append("    BorderColor red")
        lines.append("    RoundCorner 20")
        lines.append("    Shadowing true")
        lines.append("}")
        lines.append("")
        lines.append("skinparam actor {")
        lines.append("    BackgroundColor #FFFFE0")
        lines.append("    BorderColor red")
        lines.append("    BorderThickness 2")
        lines.append("}")
        lines.append("")
        lines.append("skinparam entity {")
        lines.append("    BackgroundColor #FFFFE0")
        lines.append("    BorderColor red")
        lines.append("    BorderThickness 2")
        lines.append("}")
        lines.append("")
        lines.append("skinparam database {")
        lines.append("    BackgroundColor #FFFFE0")
        lines.append("    BorderColor black")
        lines.append("    BorderThickness 2")
        lines.append("}")
        lines.append("")
        lines.append("skinparam ArrowColor red")
        lines.append("skinparam LifeLineBorderColor red")
        lines.append("")
        
        elements = {element['id']: element for element in data.get('Elements', [])}
        
        for element in elements.values():
            element_id = element['id'].replace('-', '_')
            element_type = element.get('Type', '')  # Default to empty string if 'Type' is not specified
            if element_type == "Person":
                lines.append(f"actor \"{element['Name']}\" as {element_id}")
            elif element_type == "Database":
                lines.append(f"database \"{element['Name']}\" as {element_id}")
            else:
                lines.append(f"entity \"{element['Name']}\" as {element_id}")
        
        for interaction in data_flow:
            from_participant = interaction['from'].replace('-', '_')
            to_participant = interaction['to'].replace('-', '_')
            protocol = interaction.get('Protocol', 'N/A')
            lines.append(f"{from_participant} -> {to_participant}: {protocol}")
        
        lines.append("@enduml")
        return True, "\n".join(lines)
    except Exception as e:
        Config.logger.error(f"Error generating simple PlantUML code: {str(e)}")
        return False, f"Error generating simple PlantUML code: {str(e)}"
 
def write_plantuml_file(content, file_path):
    try:
        with open(file_path, 'w') as file:
            file.write(content)
    except Exception as e:
        Config.logger.error(f"Error writing PlantUML file: {str(e)}")
        return False, f"Error writing PlantUML file: {str(e)}"
 
def generate_diagram(plantuml_jar, plantuml_file, output_dir):
    try:
        plantuml_file = os.path.abspath(plantuml_file)
        output_dir = os.path.abspath(output_dir)
        
        result = subprocess.run(['java', '-jar', plantuml_jar, '-DRELATIVE_INCLUDE="relative"', '-o', output_dir, plantuml_file], capture_output=True, text=True)
        if result.returncode != 0:
            Config.logger.error("Error generating diagram:")
            Config.logger.info(result.stderr)
            return False
        else:
            Config.logger.info(f"Diagram generated: {os.path.join(output_dir, os.path.splitext(os.path.basename(plantuml_file))[0])}.png")
            return True
    except Exception as e:
        Config.logger.error(f"Error generating diagram: {str(e)}")
        return False, f"Error generating diagram: {str(e)}"
 
def generate_diagrams(data, threat_data):
    """
    Generates diagrams from the given data and threat data.
 
    Args:
        data (dict): The YAML data.
        threat_data (dict): The threat data.
 
    Returns:
        tuple: A tuple containing a boolean indicating success or failure, and an error message if any.
    """
    try:
        os.makedirs(Config.DIAGRAM_OUTPUT_DIR, exist_ok=True)
 
        # Debug: Log the keys in the data
        Config.logger.debug(f"Keys in YAML data: {list(data.keys())}")
 
        success, plantuml_code_data_flow = generate_plantuml_code(data, threat_data, include_threats=False)
        if not success:
            Config.logger.error("Failed to generate PlantUML code for data flow diagram")
            return False, plantuml_code_data_flow
 
        plantuml_file_data_flow = os.path.join(Config.DIAGRAM_OUTPUT_DIR, 'data_flow_diagram.puml')
        write_plantuml_file(plantuml_code_data_flow, plantuml_file_data_flow)
        if not generate_diagram(Config.PLANTUML_JAR_PATH, plantuml_file_data_flow, Config.DIAGRAM_OUTPUT_DIR):
            Config.logger.error("Failed to generate data flow diagram")
            return False, "Failed to generate data flow diagram"
 
        success, simple_plantuml_code = generate_simple_plantuml_code(data)
        if not success:
            Config.logger.error("Failed to generate simple PlantUML code for sequence diagram")
            return False, simple_plantuml_code
 
        simple_plantuml_file = os.path.join(Config.DIAGRAM_OUTPUT_DIR, 'sequence_diagram.puml')
        write_plantuml_file(simple_plantuml_code, simple_plantuml_file)
        if not generate_diagram(Config.PLANTUML_JAR_PATH, simple_plantuml_file, Config.DIAGRAM_OUTPUT_DIR):
            Config.logger.error("Failed to generate sequence diagram")
            return False, "Failed to generate sequence diagram"
 
        return True, ""
    except Exception as e:
        Config.logger.error(f"Error generating diagrams: {str(e)}")
        return False, f"Error generating diagrams: {str(e)}"
 
def log(message):
    if Config.DEBUG:
        print(f"[DEBUG] {message}")
 
if __name__ == "__main__":
    success, data = read_yaml(Config.YAML_FILE_PATH)
    if not success:
        Config.logger.error(data)
        exit(1)
 
    success, threat_data = read_json(Config.THREAT_JSON_FILE_PATH)
    if not success:
        Config.logger.error(threat_data)
        exit(1)
 
    success, message = generate_diagrams(data, threat_data)
    if not success:
        Config.logger.error(message)
        exit(1)
 
    print("Done! The report has been successfully generated.")