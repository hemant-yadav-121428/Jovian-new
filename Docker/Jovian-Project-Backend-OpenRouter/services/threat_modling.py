from pathlib import Path
from flask import Flask, request, jsonify
import json
import uuid
import os
from datetime import datetime
from utils.config import Config
from mongomodels import Info, Threat, ThreatDiagram  # MongoDB models
from threatmodling.yaml_handler import YAMLDataHandler
from threatmodling.threat_modeling import ThreatModeling
from threatmodling.print_manager import PrintManager
from threatmodling.diagram_generator import read_yaml, generate_diagrams
from typing import Tuple, Union
from PIL import Image
import io

app = Flask(__name__)

def compress_png_lossless(input_path: str) -> bytes:
    """Compress PNG image losslessly using Pillow."""
    img = Image.open(input_path)
    buffer = io.BytesIO()
    img.save(buffer, format='PNG', optimize=True)
    return buffer.getvalue()

def save_threats_to_db(threat_analysis_json: str, project_name: str, service_name: str, scan_id: uuid.UUID, info_id: str, actor_id: str) -> Union[bool, Tuple[bool, str]]:
    """
    Saves threat information to MongoDB.
    """
    try:
        threats = json.loads(threat_analysis_json).get('threats', [])
        for threat in threats:
            db_threat = Threat(
                id=str(uuid.uuid4()),
                info_id=Info.objects(id=str(info_id)).first(),
                name=threat['title'],
                scan_date=datetime.now(),
                scan_id=str(scan_id),
                threat_title=threat['title'],
                threat_description=threat['description'],
                categories=", ".join(threat['categories']),
                remediation=threat['remediation'],
                threat_date=datetime.now(),
                justification='',
                risk=threat['risk'],
                is_updated=False,
                is_deleted=False,
                status='notstarted'
            )
            Config.logger.info(f"Inserting new Threat: {db_threat}")
            db_threat.save()
        return True
    except Exception as e:
        Config.logger.error(f"Error saving Threat: {str(e)}")
        return False, f"Error saving Threat: {str(e)}"

def save_diagram(info_id: str) -> Union[bool, Tuple[bool, str]]:
    """
    Saves the diagrams to MongoDB.
    """
    try:
        data_flow_diagram_path = os.path.join(Config.DIAGRAM_OUTPUT_DIR, 'data_flow_diagram.png')
        sequence_diagram_path = os.path.join(Config.DIAGRAM_OUTPUT_DIR, 'sequence_diagram.png')

        Config.logger.info(f"Data Flow Diagram Path: {data_flow_diagram_path}")
        Config.logger.info(f"Sequence Diagram Path: {sequence_diagram_path}")

        threat_diagram = ThreatDiagram(
            id=str(uuid.uuid4()),
            info_id=Info.objects(id=str(info_id)).first(),
        )

        if os.path.exists(data_flow_diagram_path):
            data_flow_diagram = compress_png_lossless(data_flow_diagram_path)
            Config.logger.info(f"Compressed Data Flow Diagram Bytes: {len(data_flow_diagram)} bytes")
            threat_diagram.flow_diagram = data_flow_diagram
        else:
            Config.logger.warning(f"Data Flow Diagram file does not exist at path: {data_flow_diagram_path}")
            return False, f"Data Flow Diagram file does not exist at path: {data_flow_diagram_path}"

        if os.path.exists(sequence_diagram_path):
            sequence_diagram = compress_png_lossless(sequence_diagram_path)
            Config.logger.info(f"Compressed Sequence Diagram Bytes: {len(sequence_diagram)} bytes")
            threat_diagram.sequence_diagram = sequence_diagram
        else:
            Config.logger.warning(f"Sequence Diagram file does not exist at path: {sequence_diagram_path}")
            return False, f"Sequence Diagram file does not exist at path: {sequence_diagram_path}"

        threat_diagram.save()
        Config.logger.info("ThreatDiagram committed to MongoDB successfully.")
        return True
    except Exception as e:
        Config.logger.error(f"Unexpected error saving ThreatDiagram: {str(e)}")
        return False, f"Unexpected error saving ThreatDiagram: {str(e)}"

def log(message: str) -> None:
    """Logs a message if debug mode is enabled."""
    if Config.DEBUG:
        print(f"[DEBUG] {message}")

def _set_info_status_failed(info_id):
    """Set Info.status to 'Failed' in MongoDB."""
    try:
        info = Info.objects(id=str(info_id)).first()
        if info:
            info.status = 'Failed'
            info.save()
            Config.logger.info(f"Set Info {info_id} status to 'Failed'")
    except Exception as e:
        Config.logger.error(f"Failed to set Info status to 'Failed': {str(e)}")

def main(yaml_file: str, info_id: str = None, actor_id: str = None, debug: bool = False) -> dict:
    """
    Main function to generate a threat modeling report from a YAML file.
    """
    try:
        Config.DEBUG = debug

        valid, service_info, message = YAMLDataHandler.load_and_validate_yaml_file(yaml_file)
        if not valid:
            if info_id:
                _set_info_status_failed(info_id)
            return {"success": False, "message": message}

        service_name = service_info.get('Description', {}).get('Name', 'Report')
        Config.set_output_file(service_name)

        # --- Update Info status to 'In_Progress' ---
        if info_id:
            try:
                info = Info.objects(id=str(info_id)).first()
                if info:
                    print(f"service_name: {service_name}")
                    info.name = service_name
                    info.status = 'In_Progress'
                    info.save()
                    Config.logger.info(f"Updated Info {info_id} status to 'In_Progress'")
            except Exception as e:
                Config.logger.error(f"Failed to update Info status to In_Progress: {str(e)}")

        scan_id = uuid.uuid4()
        if info_id is None:
            info_id = str(uuid.uuid4())

        PrintManager.print_progress(yaml_file)
        threat_modeling = ThreatModeling(json.dumps(service_info, indent=2))
        threat_analysis_result = threat_modeling.generate_threat_modeling()

        if isinstance(threat_analysis_result, Tuple):
            status, threat_analysis_json = threat_analysis_result
        else:
            threat_analysis_json = threat_analysis_result

        Config.logger.info(f"Threat Analysis JSON: {threat_analysis_json}")

        try:
            threat_data = json.loads(threat_analysis_json)
        except json.JSONDecodeError as e:
            if info_id:
                _set_info_status_failed(info_id)
            return {"success": False, "message": f"Error parsing threat analysis JSON: {str(e)}"}

        save_threats_to_db(threat_analysis_json, service_name, service_name, scan_id, info_id, actor_id)
        Config.logger.info(f"Threats saved to MongoDB for Info ID: {info_id}")

        success, data = read_yaml(yaml_file)
        if not success:
            if info_id:
                _set_info_status_failed(info_id)
            return {"success": False, "message": data}

        success, message = generate_diagrams(data, threat_data)
        if not success:
            if info_id:
                _set_info_status_failed(info_id)
            return {"success": False, "message": message}

        save_diagram(info_id)
        PrintManager.print_completion()

        # --- Update Info status to 'Completed' ---
        try:
            info = Info.objects(id=str(info_id)).first()
            if info:
                info.status = 'Completed'
                info.save()
                Config.logger.info(f"Updated Info {info_id} status to 'Completed'")
        except Exception as e:
            Config.logger.error(f"Failed to update Info status to Completed: {str(e)}")

        return {"success": True, "message": "Threat modeling completed successfully."}

    except Exception as e:
        Config.logger.error(f"Unexpected error: {str(e)}")
        if info_id:
            _set_info_status_failed(info_id)
        return {"success": False, "message": f"Unexpected error: {str(e)}"}
    finally:
        # Delete folder output
        import shutil
        base_dir = Path(os.path.abspath(__file__)).parent.parent
        output_dir = os.path.join(base_dir, "output")
        try:
            if os.path.exists(output_dir):
                shutil.rmtree(output_dir)
                Config.logger.info(f"Deleted directory: {output_dir}")
            else:
                Config.logger.info(f"Directory does not exist: {output_dir}")
        except Exception as e:
            Config.logger.error(f"Failed to delete directory {output_dir}: {e}")
        reports_dir = os.path.join(base_dir, "reports")
        try:
            if os.path.exists(reports_dir):
                shutil.rmtree(reports_dir)
                Config.logger.info(f"Deleted directory: {reports_dir}")
            else:
                Config.logger.info(f"Directory does not exist: {reports_dir}")
        except Exception as e:
            Config.logger.error(f"Failed to delete directory {reports_dir}: {e}")

