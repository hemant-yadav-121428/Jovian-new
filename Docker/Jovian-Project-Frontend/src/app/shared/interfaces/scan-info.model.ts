export interface ScanInfo {
  id: string;
  name: string;
  repoName: string;
  status: string;
  scanDate: Date;
  deletedOn: string | null;
  isDeleted: boolean;
  isUpdated: boolean;
}

export interface ScanInfoRaw {
  deleted_on: string | null;
  id: string;
  is_deleted: boolean;
  is_updated: boolean;
  name: string;
  repo_name: string;
  scan_date: string;  
  status: string;
}
