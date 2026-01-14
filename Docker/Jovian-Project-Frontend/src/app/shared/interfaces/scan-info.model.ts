export type ScanBadgeType = 'SAST' | 'DAST' | 'Threat Modeling' | 'SCA';

export interface ScanBadge {
  type: ScanBadgeType;
  label: string;
  href?: string | null;
}

export interface ScanInfo {
  id: string;
  name: string;
  repoName: string;
  status: string;
  scanDate: Date;
  deletedOn: string | null;
  isDeleted: boolean;
  isUpdated: boolean;
  scanBadges?: ScanBadge[];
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
