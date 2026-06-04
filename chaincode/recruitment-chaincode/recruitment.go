package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

const (
	ROLE_SUPERADMIN      = "SUPERADMIN"
	ROLE_ADMIN           = "ADMIN"
	ROLE_DEPT_USER       = "DEPT_USER"
	ROLE_SECTION_OFFICER = "SECTION_OFFICER"
	ROLE_UNDER_SECRETARY = "UNDER_SECRETARY"
	ROLE_SECRETARY       = "SECRETARY"
	ROLE_CHAIRMAN        = "CHAIRMAN"

	STATUS_PENDING_SECTION_OFFICER = "PENDING_SECTION_OFFICER"
	STATUS_PENDING_UNDER_SECRETARY = "PENDING_UNDER_SECRETARY"
	STATUS_PENDING_SECRETARY       = "PENDING_SECRETARY"
	STATUS_PENDING_CHAIRMAN        = "PENDING_CHAIRMAN"
	STATUS_APPROVED                = "APPROVED"
	STATUS_PUBLISHED               = "PUBLISHED"
	STATUS_REJECTED                = "REJECTED"

	IDENTITY_ACTIVE  = "ACTIVE"
	IDENTITY_RETIRED = "RETIRED"

	SUPERADMIN_MSP = "Org1MSP"
)

var (
	approvalChain = []string{ROLE_SECTION_OFFICER, ROLE_UNDER_SECRETARY, ROLE_SECRETARY, ROLE_CHAIRMAN}

	roleToStatus = map[string]string{
		ROLE_SECTION_OFFICER: STATUS_PENDING_SECTION_OFFICER,
		ROLE_UNDER_SECRETARY: STATUS_PENDING_UNDER_SECRETARY,
		ROLE_SECRETARY:       STATUS_PENDING_SECRETARY,
		ROLE_CHAIRMAN:        STATUS_PENDING_CHAIRMAN,
	}

	assignableRoles = map[string]bool{
		ROLE_ADMIN: true, ROLE_DEPT_USER: true,
		ROLE_SECTION_OFFICER: true, ROLE_UNDER_SECRETARY: true,
		ROLE_SECRETARY: true, ROLE_CHAIRMAN: true,
	}

	sha256Re = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
)

type SmartContract struct{ contractapi.Contract }

type Identity struct {
	FabricID  string `json:"fabricId"`
	ClientID  string `json:"clientId"`
	Status    string `json:"status"`
	CreatedAt string `json:"createdAt"`
	RetiredAt string `json:"retiredAt,omitempty"`
}

type Department struct {
	DocType        string `json:"docType"`
	DepartmentID   string `json:"departmentId"`
	Name           string `json:"name"`
	Code           string `json:"code"`
	DepartmentHash string `json:"departmentHash"`
	CreatedBy      string `json:"createdBy"`
	CreatedAt      string `json:"createdAt"`
	UpdatedAt      string `json:"updatedAt"`
	IsActive       bool   `json:"isActive"`
}

type ApprovalStep struct {
	Role        string `json:"role"`
	ApproverCID string `json:"approverCid"`
	Action      string `json:"action"`
	Timestamp   string `json:"timestamp"`
	Comment     string `json:"comment"`
}

type Requisition struct {
	DocType           string         `json:"docType"`
	RequisitionID     string         `json:"requisitionId"`
	DepartmentID      string         `json:"departmentId"`
	PostTitle         string         `json:"postTitle"`
	PostCount         int            `json:"postCount"`
	RequisitionHash   string         `json:"requisitionHash"`
	AdvertisementHash string         `json:"advertisementHash,omitempty"`
	Status            string         `json:"status"`
	CreatedBy         string         `json:"createdBy"`
	CreatedAt         string         `json:"createdAt"`
	UpdatedAt         string         `json:"updatedAt"`
	ApprovalChain     []ApprovalStep `json:"approvalChain"`
	RejectionReason   string         `json:"rejectionReason,omitempty"`
	PublishedAt       string         `json:"publishedAt,omitempty"`
	AppStartDate      string         `json:"appStartDate,omitempty"`
	AppEndDate        string         `json:"appEndDate,omitempty"`
	ResubmitCount     int            `json:"resubmitCount"`
}

type AuditLog struct {
	DocType   string `json:"docType"`
	EntityID  string `json:"entityId"`
	Action    string `json:"action"`
	Actor     string `json:"actor"`
	Timestamp string `json:"timestamp"`
	TxID      string `json:"txId"`
	Details   string `json:"details"`
}

func getRole(ctx contractapi.TransactionContextInterface) string {
	role, _, _ := ctx.GetClientIdentity().GetAttributeValue("role")
	return role
}

func getClientID(ctx contractapi.TransactionContextInterface) string {
	id, _ := ctx.GetClientIdentity().GetID()
	return id
}

func getTimestamp(ctx contractapi.TransactionContextInterface) string {
	ts, _ := ctx.GetStub().GetTxTimestamp()
	return time.Unix(ts.Seconds, int64(ts.Nanos)).UTC().Format(time.RFC3339)
}

func requireRole(ctx contractapi.TransactionContextInterface, roles ...string) error {
	role, found, err := ctx.GetClientIdentity().GetAttributeValue("role")
	if err != nil || !found {
		return fmt.Errorf("role attribute not found in certificate")
	}
	for _, r := range roles {
		if role == r {
			return nil
		}
	}
	return fmt.Errorf("access denied: role '%s' is not permitted for this action", role)
}

func callerFabricID(ctx contractapi.TransactionContextInterface) (string, error) {
	fabricBytes, err := ctx.GetStub().GetState(fmt.Sprintf("FABRIC_OF_%s", getClientID(ctx)))
	if err != nil || fabricBytes == nil {
		return "", fmt.Errorf("caller has no registered fabricID")
	}
	fid := string(fabricBytes)
	b, err := ctx.GetStub().GetState(fmt.Sprintf("IDENTITY_%s", fid))
	if err != nil || b == nil {
		return "", fmt.Errorf("identity not found: %s", fid)
	}
	var id Identity
	if err := json.Unmarshal(b, &id); err != nil {
		return "", fmt.Errorf("failed to deserialize identity: %w", err)
	}
	if id.Status == IDENTITY_RETIRED {
		return "", fmt.Errorf("identity '%s' is retired", fid)
	}
	return fid, nil
}

func checkActiveIdentity(ctx contractapi.TransactionContextInterface, fabricID string) error {
	b, err := ctx.GetStub().GetState(fmt.Sprintf("IDENTITY_%s", fabricID))
	if err != nil || b == nil {
		return fmt.Errorf("identity not found: %s", fabricID)
	}
	var id Identity
	if err := json.Unmarshal(b, &id); err != nil {
		return fmt.Errorf("failed to deserialize identity: %w", err)
	}
	if id.Status == IDENTITY_RETIRED {
		return fmt.Errorf("identity '%s' is retired", fabricID)
	}
	return nil
}

func putJSON(ctx contractapi.TransactionContextInterface, key string, v interface{}) error {
	b, _ := json.Marshal(v)
	return ctx.GetStub().PutState(key, b)
}

func emitEvent(ctx contractapi.TransactionContextInterface, name string, payload map[string]string) {
	b, _ := json.Marshal(payload)
	ctx.GetStub().SetEvent(name, b)
}

func auditLog(ctx contractapi.TransactionContextInterface, entityID, action, details string) {
	entry := AuditLog{
		DocType:   "AUDIT",
		EntityID:  entityID,
		Action:    action,
		Actor:     getClientID(ctx),
		Timestamp: getTimestamp(ctx),
		TxID:      ctx.GetStub().GetTxID(),
		Details:   details,
	}
	putJSON(ctx, fmt.Sprintf("AUDIT_%s_%s", entityID, ctx.GetStub().GetTxID()), entry)
}

func nonEmpty(fields map[string]string) error {
	for name, val := range fields {
		if strings.TrimSpace(val) == "" {
			return fmt.Errorf("'%s' cannot be empty", name)
		}
	}
	return nil
}

func validHash(hash, field string) error {
	if !sha256Re.MatchString(hash) {
		return fmt.Errorf("'%s' must be a valid SHA-256 hex string (64 hex characters)", field)
	}
	return nil
}

func validDates(start, end string) error {
	s, err := time.Parse(time.RFC3339, start)
	if err != nil {
		return fmt.Errorf("invalid appStartDate — use RFC3339 (e.g. 2024-01-01T00:00:00Z): %w", err)
	}
	e, err := time.Parse(time.RFC3339, end)
	if err != nil {
		return fmt.Errorf("invalid appEndDate — use RFC3339 (e.g. 2024-01-01T00:00:00Z): %w", err)
	}
	if !e.After(s) {
		return fmt.Errorf("appEndDate must be after appStartDate")
	}
	return nil
}

func loadDepartment(ctx contractapi.TransactionContextInterface, departmentID string) (*Department, error) {
	b, err := ctx.GetStub().GetState(fmt.Sprintf("DEPT_%s", departmentID))
	if err != nil || b == nil {
		return nil, fmt.Errorf("department not found: %s", departmentID)
	}
	var dept Department
	if err := json.Unmarshal(b, &dept); err != nil {
		return nil, fmt.Errorf("failed to deserialize department: %w", err)
	}
	return &dept, nil
}

func loadRequisition(ctx contractapi.TransactionContextInterface, requisitionID string) (*Requisition, error) {
	b, err := ctx.GetStub().GetState(fmt.Sprintf("REQ_%s", requisitionID))
	if err != nil || b == nil {
		return nil, fmt.Errorf("requisition not found: %s", requisitionID)
	}
	var req Requisition
	if err := json.Unmarshal(b, &req); err != nil {
		return nil, fmt.Errorf("failed to deserialize requisition: %w", err)
	}
	return &req, nil
}

func isApprovalRole(role string) bool {
	for _, r := range approvalChain {
		if r == role {
			return true
		}
	}
	return false
}

func nextRole(approvals []ApprovalStep) string {
	approved := make(map[string]bool)
	for _, a := range approvals {
		if a.Action == "APPROVED" {
			approved[a.Role] = true
		}
	}
	for _, r := range approvalChain {
		if !approved[r] {
			return r
		}
	}
	return ""
}

func hasActed(approvals []ApprovalStep, role string) bool {
	for _, a := range approvals {
		if a.Role == role {
			return true
		}
	}
	return false
}

func (s *SmartContract) RegisterSuperAdmin(ctx contractapi.TransactionContextInterface) ( string, error) {
	clientID := getClientID(ctx)
	h := sha256.Sum256([]byte(clientID))
	fabricID := "FID-" + hex.EncodeToString(h[:])[:16]
	mspID, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return "", fmt.Errorf("failed to get MSP ID: %w", err)
	}
	if mspID != SUPERADMIN_MSP {
		return "", fmt.Errorf("unauthorized: RegisterSuperAdmin only callable from %s", SUPERADMIN_MSP)
	}
	key := fmt.Sprintf("IDENTITY_%s", fabricID)
	if b, _ := ctx.GetStub().GetState(key); b != nil {
		return fabricID, nil
	}
	clientID = getClientID(ctx)
	identity := Identity{FabricID: fabricID, ClientID: clientID, Status: IDENTITY_ACTIVE, CreatedAt: getTimestamp(ctx)}
	if err := putJSON(ctx, key, identity); err != nil {
		return "", fmt.Errorf("failed to store SUPERADMIN identity: %w", err)
	}
	ctx.GetStub().PutState(fmt.Sprintf("FABRIC_OF_%s", clientID), []byte(fabricID))
	ctx.GetStub().PutState(fmt.Sprintf("ROLE_%s", fabricID), []byte(ROLE_SUPERADMIN))
	auditLog(ctx, fabricID, "SUPERADMIN_REGISTERED", fmt.Sprintf("SUPERADMIN '%s' registered via backend seeding", fabricID))
	return fabricID,nil
}

func (s *SmartContract) RegisterIdentity(ctx contractapi.TransactionContextInterface) (string, error ) {
	clientID := getClientID(ctx)
	h := sha256.Sum256([]byte(clientID))
	fabricID := "FID-" + hex.EncodeToString(h[:])[:16]
	key := fmt.Sprintf("IDENTITY_%s", fabricID)
	if b, _ := ctx.GetStub().GetState(key); b != nil {
		var existing Identity
		json.Unmarshal(b, &existing)
		if existing.Status == IDENTITY_ACTIVE {
			ctx.GetStub().PutState(fmt.Sprintf("FABRIC_OF_%s", clientID), []byte(fabricID))
			return fabricID, nil
		}
		return "", fmt.Errorf("fabricID '%s' is retired — issue a new fabricID for re-employment", fabricID)
	}
	identity := Identity{FabricID: fabricID, ClientID: clientID, Status: IDENTITY_ACTIVE, CreatedAt: getTimestamp(ctx)}
	if err := putJSON(ctx, key, identity); err != nil {
		return "", fmt.Errorf("failed to register identity: %w", err)
	}
	ctx.GetStub().PutState(fmt.Sprintf("FABRIC_OF_%s", clientID), []byte(fabricID))
	auditLog(ctx, fabricID, "REGISTER_IDENTITY", fmt.Sprintf("Identity registered for clientID '%s'", clientID))
	return fabricID, nil
}

func (s *SmartContract) RetireIdentity(ctx contractapi.TransactionContextInterface, fabricID string) error {
	if err := requireRole(ctx, ROLE_SUPERADMIN, ROLE_ADMIN); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"fabricID": fabricID}); err != nil {
		return err
	}
	if getRole(ctx) == ROLE_ADMIN {
		targetRoleBytes, _ := ctx.GetStub().GetState(fmt.Sprintf("ROLE_%s", fabricID))
		targetRole := string(targetRoleBytes)
		if targetRole == ROLE_SUPERADMIN || targetRole == ROLE_ADMIN {
			return fmt.Errorf("ADMIN cannot retire a '%s' identity", targetRole)
		}
	}
	key := fmt.Sprintf("IDENTITY_%s", fabricID)
	b, err := ctx.GetStub().GetState(key)
	if err != nil || b == nil {
		return fmt.Errorf("identity not found: %s", fabricID)
	}
	var identity Identity
	if err := json.Unmarshal(b, &identity); err != nil {
		return fmt.Errorf("failed to deserialize identity: %w", err)
	}
	if identity.Status == IDENTITY_RETIRED {
		return fmt.Errorf("identity '%s' is already retired", fabricID)
	}
	identity.Status = IDENTITY_RETIRED
	identity.RetiredAt = getTimestamp(ctx)
	if err := putJSON(ctx, key, identity); err != nil {
		return err
	}
	ctx.GetStub().DelState(fmt.Sprintf("ROLE_%s", fabricID))
	emitEvent(ctx, "IdentityRetired", map[string]string{"fabricID": fabricID})
	auditLog(ctx, fabricID, "IDENTITY_RETIRED", fmt.Sprintf("Identity '%s' retired by '%s'", fabricID, getClientID(ctx)))
	return nil
}

func (s *SmartContract) DirectAssignRole(ctx contractapi.TransactionContextInterface, targetFabricID, newRole string) error {
	if err := requireRole(ctx, ROLE_SUPERADMIN); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"targetFabricID": targetFabricID, "newRole": newRole}); err != nil {
		return err
	}
	if !assignableRoles[newRole] {
		return fmt.Errorf("invalid role '%s' — assignable: ADMIN, DEPT_USER, SECTION_OFFICER, UNDER_SECRETARY, SECRETARY, CHAIRMAN", newRole)
	}
	if err := checkActiveIdentity(ctx, targetFabricID); err != nil {
		return fmt.Errorf("target: %w", err)
	}
	if err := ctx.GetStub().PutState(fmt.Sprintf("ROLE_%s", targetFabricID), []byte(newRole)); err != nil {
		return fmt.Errorf("failed to assign role: %w", err)
	}
	emitEvent(ctx, "RoleAssigned", map[string]string{"targetFabricID": targetFabricID, "newRole": newRole, "assignedBy": getClientID(ctx)})
	auditLog(ctx, targetFabricID, "ROLE_ASSIGNED", fmt.Sprintf("Role '%s' assigned to '%s'", newRole, targetFabricID))
	return nil
}

func (s *SmartContract) RevokeRole(ctx contractapi.TransactionContextInterface, targetFabricID string) error {
	if err := requireRole(ctx, ROLE_SUPERADMIN); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"targetFabricID": targetFabricID}); err != nil {
		return err
	}
	callerFID, err := callerFabricID(ctx)
	if err != nil {
		return err
	}
	if callerFID == targetFabricID {
		return fmt.Errorf("SUPERADMIN cannot revoke their own role")
	}
	if err := checkActiveIdentity(ctx, targetFabricID); err != nil {
		return fmt.Errorf("target: %w", err)
	}
	roleKey := fmt.Sprintf("ROLE_%s", targetFabricID)
	existing, _ := ctx.GetStub().GetState(roleKey)
	if existing == nil {
		return fmt.Errorf("no role assigned to fabricID '%s'", targetFabricID)
	}
	previousRole := string(existing)
	if err := ctx.GetStub().DelState(roleKey); err != nil {
		return fmt.Errorf("failed to revoke role: %w", err)
	}
	emitEvent(ctx, "RoleRevoked", map[string]string{"targetFabricID": targetFabricID, "revokedRole": previousRole, "revokedBy": getClientID(ctx)})
	auditLog(ctx, targetFabricID, "ROLE_REVOKED", fmt.Sprintf("Role '%s' revoked from '%s'", previousRole, targetFabricID))
	return nil
}

func (s *SmartContract) CreateDepartment(ctx contractapi.TransactionContextInterface, departmentID, name, code, departmentHash string) error {
	if err := requireRole(ctx, ROLE_ADMIN); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"departmentID": departmentID, "name": name, "code": code, "departmentHash": departmentHash}); err != nil {
		return err
	}
	if err := validHash(departmentHash, "departmentHash"); err != nil {
		return err
	}
	if b, _ := ctx.GetStub().GetState(fmt.Sprintf("DEPT_%s", departmentID)); b != nil {
		return fmt.Errorf("department '%s' already exists", departmentID)
	}
	t := getTimestamp(ctx)
	dept := Department{
		DocType: "DEPARTMENT", DepartmentID: departmentID, Name: name, Code: code,
		DepartmentHash: departmentHash, CreatedBy: getClientID(ctx), CreatedAt: t, UpdatedAt: t, IsActive: true,
	}
	if err := putJSON(ctx, fmt.Sprintf("DEPT_%s", departmentID), dept); err != nil {
		return fmt.Errorf("failed to create department: %w", err)
	}
	emitEvent(ctx, "DepartmentCreated", map[string]string{"departmentID": departmentID, "name": name, "createdBy": getClientID(ctx)})
	auditLog(ctx, departmentID, "DEPARTMENT_CREATED", fmt.Sprintf("Department '%s' (%s) created", name, code))
	return nil
}

func (s *SmartContract) UpdateDepartment(ctx contractapi.TransactionContextInterface, departmentID, name, code, departmentHash string) error {
	if err := requireRole(ctx, ROLE_ADMIN); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"departmentID": departmentID, "name": name, "code": code, "departmentHash": departmentHash}); err != nil {
		return err
	}
	if err := validHash(departmentHash, "departmentHash"); err != nil {
		return err
	}
	dept, err := loadDepartment(ctx, departmentID)
	if err != nil {
		return err
	}
	if !dept.IsActive {
		return fmt.Errorf("cannot update inactive department '%s'", departmentID)
	}
	dept.Name, dept.Code, dept.DepartmentHash, dept.UpdatedAt = name, code, departmentHash, getTimestamp(ctx)
	if err := putJSON(ctx, fmt.Sprintf("DEPT_%s", departmentID), dept); err != nil {
		return fmt.Errorf("failed to update department: %w", err)
	}
	emitEvent(ctx, "DepartmentUpdated", map[string]string{"departmentID": departmentID, "updatedBy": getClientID(ctx)})
	auditLog(ctx, departmentID, "DEPARTMENT_UPDATED", fmt.Sprintf("Department '%s' updated", departmentID))
	return nil
}

func (s *SmartContract) DeactivateDepartment(ctx contractapi.TransactionContextInterface, departmentID string) error {
	if err := requireRole(ctx, ROLE_ADMIN); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"departmentID": departmentID}); err != nil {
		return err
	}
	dept, err := loadDepartment(ctx, departmentID)
	if err != nil {
		return err
	}
	if !dept.IsActive {
		return fmt.Errorf("department '%s' is already inactive", departmentID)
	}
	dept.IsActive, dept.UpdatedAt = false, getTimestamp(ctx)
	if err := putJSON(ctx, fmt.Sprintf("DEPT_%s", departmentID), dept); err != nil {
		return err
	}
	auditLog(ctx, departmentID, "DEPARTMENT_DEACTIVATED", fmt.Sprintf("Department '%s' deactivated", departmentID))
	return nil
}

func (s *SmartContract) CreateRequisition(
	ctx contractapi.TransactionContextInterface,
	requisitionID, departmentID, postTitle string,
	postCount int,
	requisitionHash, appStartDate, appEndDate string,
) error {
	if err := requireRole(ctx, ROLE_DEPT_USER); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{
		"requisitionID": requisitionID, "departmentID": departmentID,
		"postTitle": postTitle, "requisitionHash": requisitionHash,
		"appStartDate": appStartDate, "appEndDate": appEndDate,
	}); err != nil {
		return err
	}
	if postCount <= 0 {
		return fmt.Errorf("postCount must be greater than zero")
	}
	if err := validHash(requisitionHash, "requisitionHash"); err != nil {
		return err
	}
	if err := validDates(appStartDate, appEndDate); err != nil {
		return err
	}
	fid, err := callerFabricID(ctx)
	if err != nil {
		return err
	}
	dept, err := loadDepartment(ctx, departmentID)
	if err != nil {
		return err
	}
	if !dept.IsActive {
		return fmt.Errorf("department '%s' is inactive", departmentID)
	}
	if b, _ := ctx.GetStub().GetState(fmt.Sprintf("REQ_%s", requisitionID)); b != nil {
		return fmt.Errorf("requisition '%s' already exists", requisitionID)
	}
	t := getTimestamp(ctx)
	req := Requisition{
		DocType: "REQUISITION", RequisitionID: requisitionID, DepartmentID: departmentID,
		PostTitle: postTitle, PostCount: postCount, RequisitionHash: requisitionHash,
		Status: STATUS_PENDING_SECTION_OFFICER, CreatedBy: fid,
		CreatedAt: t, UpdatedAt: t, ApprovalChain: []ApprovalStep{},
		AppStartDate: appStartDate, AppEndDate: appEndDate,
	}
	if err := putJSON(ctx, fmt.Sprintf("REQ_%s", requisitionID), req); err != nil {
		return fmt.Errorf("failed to create requisition: %w", err)
	}
	emitEvent(ctx, "RequisitionCreated", map[string]string{"requisitionID": requisitionID, "departmentID": departmentID, "postTitle": postTitle, "createdBy": fid})
	auditLog(ctx, requisitionID, "REQUISITION_CREATED", fmt.Sprintf("Requisition '%s' for '%s' created by '%s'", requisitionID, postTitle, fid))
	return nil
}

func (s *SmartContract) AmendRequisition(
	ctx contractapi.TransactionContextInterface,
	requisitionID, postTitle string,
	postCount int,
	requisitionHash, appStartDate, appEndDate string,
) error {
	if err := requireRole(ctx, ROLE_DEPT_USER); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{
		"requisitionID": requisitionID, "postTitle": postTitle,
		"requisitionHash": requisitionHash, "appStartDate": appStartDate, "appEndDate": appEndDate,
	}); err != nil {
		return err
	}
	if postCount <= 0 {
		return fmt.Errorf("postCount must be greater than zero")
	}
	if err := validHash(requisitionHash, "requisitionHash"); err != nil {
		return err
	}
	if err := validDates(appStartDate, appEndDate); err != nil {
		return err
	}
	fid, err := callerFabricID(ctx)
	if err != nil {
		return err
	}
	req, err := loadRequisition(ctx, requisitionID)
	if err != nil {
		return err
	}
	if req.CreatedBy != fid {
		return fmt.Errorf("only the original creator can amend this requisition")
	}
	if req.Status != STATUS_PENDING_SECTION_OFFICER || len(req.ApprovalChain) > 0 {
		return fmt.Errorf("requisition can only be amended before any approver has acted (status: %s)", req.Status)
	}
	req.PostTitle, req.PostCount, req.RequisitionHash = postTitle, postCount, requisitionHash
	req.AppStartDate, req.AppEndDate, req.UpdatedAt = appStartDate, appEndDate, getTimestamp(ctx)
	if err := putJSON(ctx, fmt.Sprintf("REQ_%s", requisitionID), req); err != nil {
		return fmt.Errorf("failed to amend requisition: %w", err)
	}
	auditLog(ctx, requisitionID, "REQUISITION_AMENDED", fmt.Sprintf("Requisition '%s' amended by '%s'", requisitionID, fid))
	return nil
}

func (s *SmartContract) ResubmitRequisition(ctx contractapi.TransactionContextInterface, requisitionID, newRequisitionHash string) error {
	if err := requireRole(ctx, ROLE_DEPT_USER); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"requisitionID": requisitionID, "newRequisitionHash": newRequisitionHash}); err != nil {
		return err
	}
	if err := validHash(newRequisitionHash, "newRequisitionHash"); err != nil {
		return err
	}
	fid, err := callerFabricID(ctx)
	if err != nil {
		return err
	}
	req, err := loadRequisition(ctx, requisitionID)
	if err != nil {
		return err
	}
	if req.CreatedBy != fid {
		return fmt.Errorf("only the original creator can resubmit this requisition")
	}
	if req.Status != STATUS_REJECTED {
		return fmt.Errorf("only REJECTED requisitions can be resubmitted (status: %s)", req.Status)
	}
	req.RequisitionHash = newRequisitionHash
	req.Status = STATUS_PENDING_SECTION_OFFICER
	req.ApprovalChain = []ApprovalStep{}
	req.RejectionReason = ""
	req.ResubmitCount++
	req.UpdatedAt = getTimestamp(ctx)
	if err := putJSON(ctx, fmt.Sprintf("REQ_%s", requisitionID), req); err != nil {
		return fmt.Errorf("failed to resubmit requisition: %w", err)
	}
	emitEvent(ctx, "RequisitionResubmitted", map[string]string{"requisitionID": requisitionID, "resubmittedBy": fid})
	auditLog(ctx, requisitionID, "REQUISITION_RESUBMITTED", fmt.Sprintf("Requisition '%s' resubmitted by '%s' (#%d)", requisitionID, fid, req.ResubmitCount))
	return nil
}

func (s *SmartContract) ApproveRequisition(ctx contractapi.TransactionContextInterface, requisitionID, comment string) error {
	role := getRole(ctx)
	if !isApprovalRole(role) {
		return fmt.Errorf("access denied: role '%s' is not in the approval chain", role)
	}
	if _, err := callerFabricID(ctx); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"requisitionID": requisitionID}); err != nil {
		return err
	}
	req, err := loadRequisition(ctx, requisitionID)
	if err != nil {
		return err
	}
	if req.Status == STATUS_REJECTED || req.Status == STATUS_PUBLISHED {
		return fmt.Errorf("cannot approve a requisition with status '%s'", req.Status)
	}
	if hasActed(req.ApprovalChain, role) {
		return fmt.Errorf("role '%s' has already acted on this requisition", role)
	}
	if next := nextRole(req.ApprovalChain); next != role {
		return fmt.Errorf("out of order: '%s' must approve before '%s'", next, role)
	}
	t := getTimestamp(ctx)
	req.ApprovalChain = append(req.ApprovalChain, ApprovalStep{Role: role, ApproverCID: getClientID(ctx), Action: "APPROVED", Timestamp: t, Comment: comment})
	req.UpdatedAt = t
	if remaining := nextRole(req.ApprovalChain); remaining == "" {
		req.Status = STATUS_APPROVED
	} else {
		req.Status = roleToStatus[remaining]
	}
	if err := putJSON(ctx, fmt.Sprintf("REQ_%s", requisitionID), req); err != nil {
		return err
	}
	emitEvent(ctx, "RequisitionApproved", map[string]string{"requisitionID": requisitionID, "approvedBy": role, "newStatus": req.Status})
	auditLog(ctx, requisitionID, "REQUISITION_APPROVED", fmt.Sprintf("Requisition '%s' approved by '%s' — status: '%s'", requisitionID, role, req.Status))
	return nil
}

func (s *SmartContract) RejectRequisition(ctx contractapi.TransactionContextInterface, requisitionID, reason string) error {
	role := getRole(ctx)
	if !isApprovalRole(role) {
		return fmt.Errorf("access denied: role '%s' is not in the approval chain", role)
	}
	if _, err := callerFabricID(ctx); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"requisitionID": requisitionID, "reason": reason}); err != nil {
		return err
	}
	req, err := loadRequisition(ctx, requisitionID)
	if err != nil {
		return err
	}
	if req.Status == STATUS_REJECTED || req.Status == STATUS_PUBLISHED || req.Status == STATUS_APPROVED {
		return fmt.Errorf("cannot reject a requisition with status '%s'", req.Status)
	}
	if next := nextRole(req.ApprovalChain); next != role {
		return fmt.Errorf("not your turn: '%s' must act before '%s'", next, role)
	}
	t := getTimestamp(ctx)
	req.ApprovalChain = append(req.ApprovalChain, ApprovalStep{Role: role, ApproverCID: getClientID(ctx), Action: "REJECTED", Timestamp: t, Comment: reason})
	req.Status = STATUS_REJECTED
	req.RejectionReason = reason
	req.UpdatedAt = t
	if err := putJSON(ctx, fmt.Sprintf("REQ_%s", requisitionID), req); err != nil {
		return err
	}
	emitEvent(ctx, "RequisitionRejected", map[string]string{"requisitionID": requisitionID, "rejectedBy": role, "reason": reason})
	auditLog(ctx, requisitionID, "REQUISITION_REJECTED", fmt.Sprintf("Requisition '%s' rejected by '%s': %s", requisitionID, role, reason))
	return nil
}

func (s *SmartContract) PublishRequisition(ctx contractapi.TransactionContextInterface, requisitionID, advertisementHash string) error {
	if err := requireRole(ctx, ROLE_CHAIRMAN); err != nil {
		return err
	}
	if _, err := callerFabricID(ctx); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"requisitionID": requisitionID, "advertisementHash": advertisementHash}); err != nil {
		return err
	}
	if err := validHash(advertisementHash, "advertisementHash"); err != nil {
		return err
	}
	req, err := loadRequisition(ctx, requisitionID)
	if err != nil {
		return err
	}
	if req.Status != STATUS_APPROVED {
		return fmt.Errorf("only APPROVED requisitions can be published (status: %s)", req.Status)
	}
	t := getTimestamp(ctx)
	req.Status, req.AdvertisementHash, req.PublishedAt, req.UpdatedAt = STATUS_PUBLISHED, advertisementHash, t, t
	if err := putJSON(ctx, fmt.Sprintf("REQ_%s", requisitionID), req); err != nil {
		return err
	}
	emitEvent(ctx, "RequisitionPublished", map[string]string{"requisitionID": requisitionID, "publishedAt": t, "advertisementHash": advertisementHash})
	auditLog(ctx, requisitionID, "REQUISITION_PUBLISHED", fmt.Sprintf("Requisition '%s' published by CHAIRMAN '%s'", requisitionID, getClientID(ctx)))
	return nil
}

func (s *SmartContract) VerifyRequisitionHash(ctx contractapi.TransactionContextInterface, requisitionID, hashToVerify string) (bool, error) {
	if err := nonEmpty(map[string]string{"requisitionID": requisitionID, "hashToVerify": hashToVerify}); err != nil {
		return false, err
	}
	req, err := loadRequisition(ctx, requisitionID)
	if err != nil {
		return false, err
	}
	return req.RequisitionHash == hashToVerify || req.AdvertisementHash == hashToVerify, nil
}

func main() {
	cc, err := contractapi.NewChaincode(new(SmartContract))
	if err != nil {
		panic(err.Error())
	}
	if err := cc.Start(); err != nil {
		panic(err.Error())
	}
}