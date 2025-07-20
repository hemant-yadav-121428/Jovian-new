from pathlib import Path
from flask import Flask
import json
import uuid
import os
from datetime import datetime
from typing import Tuple, Union
from PIL import Image
import io
import shutil

from utils.config import Config
from mongomodels import Info, ThreatReport, ThreatItem, InfoStatusEnum, ThreatRiskEnum
from threatmodling.yaml_handler import YAMLDataHandler
from threatmodling.threat_modeling import ThreatModeling
from threatmodling.print_manager import PrintManager
from threatmodling.diagram_generator import read_yaml, generate_diagrams

app = Flask(__name__)


def compress_png_lossless(input_path: str) -> bytes:
    """Compress PNG image losslessly using Pillow."""
    img = Image.open(input_path)
    buffer = io.BytesIO()
    img.save(buffer, format='PNG', optimize=True)
    return buffer.getvalue()


def update_info_status(info_id: str, status: InfoStatusEnum) -> None:
    """Update the status of Info document in MongoDB."""
    try:
        info = Info.objects(id=str(info_id)).first()
        if info:
            info.status = status
            info.save()
            Config.logger.info(f"Updated Info {info_id} status to '{status}'")
    except Exception as e:
        Config.logger.error(f"Failed to update Info status to '{status}': {str(e)}")


def cleanup_directory(relative_path: str) -> None:
    """Deletes a directory if it exists."""
    try:
        base_dir = Path(os.path.abspath(__file__)).parent.parent
        dir_path = os.path.join(base_dir, relative_path)
        if os.path.exists(dir_path):
            shutil.rmtree(dir_path)
            Config.logger.info(f"Deleted directory: {dir_path}")
        else:
            Config.logger.info(f"Directory does not exist: {dir_path}")
    except Exception as e:
        Config.logger.error(f"Failed to delete directory {relative_path}: {e}")


def save_threat_report_to_db(threat_analysis_json: str, scan_id: uuid.UUID, info_id: str, actor_id: str) -> Union[bool, Tuple[bool, str]]:
    """
    Saves threat information and diagrams to ThreatReport in MongoDB.
    """
    try:
        threats = json.loads(threat_analysis_json).get('threats', [])
        threat_items = []
        for threat in threats:
            # Convert risk string to Enum
            risk_str = threat.get('risk', None)
            risk_enum = None
            if risk_str:
                risk_enum = ThreatRiskEnum[risk_str.upper()] if risk_str.upper() in ThreatRiskEnum.__members__ else None
                # If not found by name, try by value
                if not risk_enum:
                    for enum_val in ThreatRiskEnum:
                        if enum_val.value == risk_str.lower():
                            risk_enum = enum_val
                            break

            threat_item = ThreatItem(
                name=threat.get('title', ''),
                scan_id=str(scan_id),
                threat_title=threat.get('title', ''),
                threat_description=threat.get('description', ''),
                categories=", ".join(threat.get('categories', [])),
                remediation=threat.get('remediation', ''),
                threat_date=datetime.now(),
                justification='',
                risk=risk_enum,  # Use Enum here
                status=None,
                comment=''
            )
            threat_items.append(threat_item)

        data_flow_diagram_path = os.path.join(Config.DIAGRAM_OUTPUT_DIR, 'data_flow_diagram.png')
        sequence_diagram_path = os.path.join(Config.DIAGRAM_OUTPUT_DIR, 'sequence_diagram.png')

        flow_diagram = None
        sequence_diagram = None

        if os.path.exists(data_flow_diagram_path):
            flow_diagram = compress_png_lossless(data_flow_diagram_path)
            Config.logger.info(f"Compressed Data Flow Diagram Bytes: {len(flow_diagram)} bytes")
        else:
            Config.logger.warning(f"Data Flow Diagram file does not exist at path: {data_flow_diagram_path}")

        if os.path.exists(sequence_diagram_path):
            sequence_diagram = compress_png_lossless(sequence_diagram_path)
            Config.logger.info(f"Compressed Sequence Diagram Bytes: {len(sequence_diagram)} bytes")
        else:
            Config.logger.warning(f"Sequence Diagram file does not exist at path: {sequence_diagram_path}")

        threat_report = ThreatReport(
            id=str(uuid.uuid4()),
            info_id=Info.objects(id=str(info_id)).first(),
            actor_id=actor_id,
            scan_date=datetime.now(),
            threats=threat_items,
            flow_diagram=flow_diagram,
            sequence_diagram=sequence_diagram
        )
        threat_report.save()
        Config.logger.info("ThreatReport committed to MongoDB successfully.")
        return True
    except Exception as e:
        Config.logger.error(f"Error saving ThreatReport: {str(e)}")
        return False, f"Error saving ThreatReport: {str(e)}"


def log(message: str) -> None:
    """Logs a message if debug mode is enabled."""
    if Config.DEBUG:
        print(f"[DEBUG] {message}")


def main(yaml_file: str, info_id: str = None, actor_id: str = None, debug: bool = False) -> dict:
    """
    Main function to generate a threat modeling report from a YAML file.
    """
    try:
        Config.DEBUG = debug

        valid, service_info, message = YAMLDataHandler.load_and_validate_yaml_file(yaml_file)
        if not valid:
            if info_id:
                update_info_status(info_id, InfoStatusEnum.FAILED)
            return {"success": False, "message": message}

        service_name = service_info.get('Description', {}).get('Name', 'Report')
        Config.set_output_file(service_name)

        if info_id:
            update_info_status(info_id, InfoStatusEnum.IN_PROGRESS)

        scan_id = uuid.uuid4()
        if info_id is None:
            info_id = str(uuid.uuid4())

        PrintManager.print_progress(yaml_file)

        threat_modeling = ThreatModeling(json.dumps(service_info, indent=2))
        threat_analysis_result = threat_modeling.generate_threat_modeling()

        threat_analysis_json = threat_analysis_result[1] if isinstance(threat_analysis_result, Tuple) else threat_analysis_result
        Config.logger.info(f"Threat Analysis JSON: {threat_analysis_json}")

        try:
            threat_data = json.loads(threat_analysis_json)
        except json.JSONDecodeError as e:
            update_info_status(info_id, InfoStatusEnum.FAILED)
            return {"success": False, "message": f"Error parsing threat analysis JSON: {str(e)}"}


        success, data = read_yaml(yaml_file)
        if not success:
            update_info_status(info_id, InfoStatusEnum.FAILED)
            return {"success": False, "message": data}

        success, message = generate_diagrams(data, threat_data)
        if not success:
            update_info_status(info_id, InfoStatusEnum.FAILED)
            return {"success": False, "message": message}

        save_threat_report_to_db(threat_analysis_json, scan_id, info_id, actor_id)
        Config.logger.info(f"ThreatReport saved to MongoDB for Info ID: {info_id}")

        PrintManager.print_completion()

        update_info_status(info_id, InfoStatusEnum.COMPLETED)
        return {"success": True, "message": "Threat modeling completed successfully."}

    except Exception as e:
        Config.logger.error(f"Unexpected error: {str(e)}")
        update_info_status(info_id, InfoStatusEnum.FAILED)
        return {"success": False, "message": f"Unexpected error: {str(e)}"}

    finally:
        cleanup_directory("output")
        cleanup_directory("reports")
