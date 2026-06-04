package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

const (
	ROLE_SUPERADMIN = "SUPERADMIN"
	ROLE_ADMIN      = "ADMIN"
	ROLE_CANDIDATE  = "CANDIDATE"

	IDENTITY_ACTIVE  = "ACTIVE"
	IDENTITY_RETIRED = "RETIRED"

	OTR_SUBMITTED = "SUBMITTED"
	OTR_LOCKED    = "LOCKED"

	APP_SUBMITTED    = "SUBMITTED"
	APP_UNDER_REVIEW = "UNDER_REVIEW"
	APP_ACCEPTED     = "ACCEPTED"
	APP_REJECTED     = "REJECTED"

	DOC_PENDING  = "PENDING"
	DOC_VERIFIED = "VERIFIED"
	DOC_REJECTED = "REJECTED"

	DOC_AADHAAR         = "AADHAAR"
	DOC_DRIVING_LICENSE = "DRIVING_LICENSE"
	DOC_PAN             = "PAN"
	DOC_VOTER_ID        = "VOTER_ID"
	DOC_MARKSHEET_10    = "MARKSHEET_10"
	DOC_MARKSHEET_12    = "MARKSHEET_12"
	DOC_GRADUATION      = "GRADUATION"
	DOC_POST_GRADUATION = "POST_GRADUATION"
	DOC_PWD             = "PWD"
	DOC_CASTE           = "CASTE"
	DOC_WIDOW           = "WIDOW"
	DOC_SPORTS          = "SPORTS"
	DOC_EX_SERVICEMEN   = "EX_SERVICEMEN"

	EDU_10TH     = "10TH"
	EDU_12TH     = "12TH"
	EDU_GRADUATE = "GRADUATE"
	EDU_PG       = "PG"

	CAT_UR  = "UR"
	CAT_OBC = "OBC"
	CAT_SC  = "SC"
	CAT_ST  = "ST"
	CAT_EWS = "EWS"

	ADMITCARD_ISSUED = "ISSUED"
)

var (
	sha256Re = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

	validDocCategories = map[string]bool{
		DOC_AADHAAR: true, DOC_DRIVING_LICENSE: true, DOC_PAN: true,
		DOC_VOTER_ID: true, DOC_MARKSHEET_10: true, DOC_MARKSHEET_12: true,
		DOC_GRADUATION: true, DOC_POST_GRADUATION: true, DOC_PWD: true,
		DOC_CASTE: true, DOC_WIDOW: true, DOC_SPORTS: true, DOC_EX_SERVICEMEN: true,
	}
	validDocStatuses     = map[string]bool{DOC_VERIFIED: true, DOC_REJECTED: true}
	validCategories      = map[string]bool{CAT_UR: true, CAT_OBC: true, CAT_SC: true, CAT_ST: true, CAT_EWS: true}
	validEducationLevels = map[string]bool{EDU_10TH: true, EDU_12TH: true, EDU_GRADUATE: true, EDU_PG: true}
)

type SmartContract struct{ contractapi.Contract }

type Identity struct {
	FabricID  string `json:"fabricId"`
	ClientID  string `json:"clientId"`
	Status    string `json:"status"`
	CreatedAt string `json:"createdAt"`
	RetiredAt string `json:"retiredAt,omitempty"`
}

type OTR struct {
	DocType        string `json:"docType"`
	OTRID          string `json:"otrId"`
	CandidateID    string `json:"candidateId"`
	OTRHash        string `json:"otrHash"`
	PhotoHash      string `json:"photoHash"`
	SignatureHash  string `json:"signatureHash"`
	AadhaarHash    string `json:"aadhaarHash"`
	Category       string `json:"category"`
	EducationLevel string `json:"educationLevel"`
	IsPWD          bool   `json:"isPWD"`
	IsSports       bool   `json:"isSports"`
	IsWidow        bool   `json:"isWidow"`
	IsExSoldier    bool   `json:"isExSoldier"`
	IsGovtEmployee bool   `json:"isGovtEmployee"`
	Status         string `json:"status"`
	CreatedAt      string `json:"createdAt"`
	UpdatedAt      string `json:"updatedAt"`
}

type Application struct {
	DocType              string `json:"docType"`
	AppID                string `json:"appId"`
	RequisitionID        string `json:"requisitionId"`
	AdvNumber            string `json:"advNumber"`
	OTRID                string `json:"otrId"`
	CandidateID          string `json:"candidateId"`
	AppFormHash          string `json:"appFormHash"`
	FeeHash              string `json:"feeHash"`
	TxnID                string `json:"txnId"`
	FeeAmount            string `json:"feeAmount"`
	LocationPref1        string `json:"locationPref1"`
	LocationPref2        string `json:"locationPref2"`
	LocationPref3        string `json:"locationPref3"`
	AppliedCategory      string `json:"appliedCategory"`
	EligibilityConfirmed bool   `json:"eligibilityConfirmed"`
	Status               string `json:"status"`
	RejectionReason      string `json:"rejectionReason,omitempty"`
	ReviewedBy           string `json:"reviewedBy,omitempty"`
	ReviewedAt           string `json:"reviewedAt,omitempty"`
	CreatedAt            string `json:"createdAt"`
	UpdatedAt            string `json:"updatedAt"`
}

type Document struct {
	DocType     string `json:"docType"`
	DocID       string `json:"docId"`
	AppID       string `json:"appId"`
	CandidateID string `json:"candidateId"`
	DocCategory string `json:"docCategory"`
	DocHash     string `json:"docHash"`
	Status      string `json:"status"`
	Remarks     string `json:"remarks,omitempty"`
	VerifiedBy  string `json:"verifiedBy,omitempty"`
	VerifiedAt  string `json:"verifiedAt,omitempty"`
	CreatedAt   string `json:"createdAt"`
	UpdatedAt   string `json:"updatedAt"`
}

type AdmitCard struct {
	DocType       string `json:"docType"`
	HallTicketNo  string `json:"hallTicketNo"`
	AppID         string `json:"appId"`
	OTRID         string `json:"otrId"`
	CandidateID   string `json:"candidateId"`
	AdvNumber     string `json:"advNumber"`
	PostName      string `json:"postName"`
	SeatNumber    string `json:"seatNumber"`
	CentreCode    string `json:"centreCode"`
	ExamDate      string `json:"examDate"`
	ReportingTime string `json:"reportingTime"`
	ExamTime      string `json:"examTime"`
	DurationMins  int    `json:"durationMins"`
	VenueName     string `json:"venueName"`
	VenueAddress  string `json:"venueAddress"`
	AdmitCardHash string `json:"admitCardHash"`
	Status        string `json:"status"`
	IssuedBy      string `json:"issuedBy"`
	IssuedAt      string `json:"issuedAt"`
}

type AdmitCardBatch struct {
	DocType    string `json:"docType"`
	BatchID    string `json:"batchId"`
	ReqID      string `json:"reqId"`
	DeptID     string `json:"deptId"`
	TotalCount int    `json:"totalCount"`
	BatchHash  string `json:"batchHash"`
	IssuedBy   string `json:"issuedBy"`
	IssuedAt   string `json:"issuedAt"`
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

func loadOTR(ctx contractapi.TransactionContextInterface, otrID string) (*OTR, error) {
	b, err := ctx.GetStub().GetState(fmt.Sprintf("OTR_%s", otrID))
	if err != nil || b == nil {
		return nil, fmt.Errorf("OTR not found: %s", otrID)
	}
	var otr OTR
	if err := json.Unmarshal(b, &otr); err != nil {
		return nil, fmt.Errorf("failed to deserialize OTR: %w", err)
	}
	return &otr, nil
}

func loadApplication(ctx contractapi.TransactionContextInterface, appID string) (*Application, error) {
	b, err := ctx.GetStub().GetState(fmt.Sprintf("APP_%s", appID))
	if err != nil || b == nil {
		return nil, fmt.Errorf("application not found: %s", appID)
	}
	var app Application
	if err := json.Unmarshal(b, &app); err != nil {
		return nil, fmt.Errorf("failed to deserialize application: %w", err)
	}
	return &app, nil
}

func loadDocument(ctx contractapi.TransactionContextInterface, docID string) (*Document, error) {
	b, err := ctx.GetStub().GetState(fmt.Sprintf("DOC_%s", docID))
	if err != nil || b == nil {
		return nil, fmt.Errorf("document not found: %s", docID)
	}
	var doc Document
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("failed to deserialize document: %w", err)
	}
	return &doc, nil
}

func loadAdmitCard(ctx contractapi.TransactionContextInterface, hallTicketNo string) (*AdmitCard, error) {
	b, err := ctx.GetStub().GetState(fmt.Sprintf("ADMITCARD_%s", hallTicketNo))
	if err != nil || b == nil {
		return nil, fmt.Errorf("admit card not found: %s", hallTicketNo)
	}
	var ac AdmitCard
	if err := json.Unmarshal(b, &ac); err != nil {
		return nil, fmt.Errorf("failed to deserialize admit card: %w", err)
	}
	return &ac, nil
}

func (s *SmartContract) RegisterCandidate(ctx contractapi.TransactionContextInterface) (string, error) {
	if err := requireRole(ctx, ROLE_CANDIDATE); err != nil {
		return "", err
	}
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
		return "", fmt.Errorf("identity '%s' is retired", fabricID)
	}

	identity := Identity{
		FabricID:  fabricID,
		ClientID:  clientID,
		Status:    IDENTITY_ACTIVE,
		CreatedAt: getTimestamp(ctx),
	}
	if err := putJSON(ctx, key, identity); err != nil {
		return "", fmt.Errorf("failed to register candidate: %w", err)
	}
	ctx.GetStub().PutState(fmt.Sprintf("FABRIC_OF_%s", clientID), []byte(fabricID))
	ctx.GetStub().PutState(fmt.Sprintf("ROLE_%s", fabricID), []byte(ROLE_CANDIDATE))

	emitEvent(ctx, "CandidateRegistered", map[string]string{"fabricID": fabricID})
	auditLog(ctx, fabricID, "CANDIDATE_REGISTERED", fmt.Sprintf("Candidate '%s' registered", fabricID))
	return fabricID, nil
}

func (s *SmartContract) RegisterIdentity(ctx contractapi.TransactionContextInterface) (string, error) {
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
		return "", fmt.Errorf("identity '%s' is retired", fabricID)
	}

	role, _, _ := ctx.GetClientIdentity().GetAttributeValue("role")

	identity := Identity{
		FabricID:  fabricID,
		ClientID:  clientID,
		Status:    IDENTITY_ACTIVE,
		CreatedAt: getTimestamp(ctx),
	}
	if err := putJSON(ctx, key, identity); err != nil {
		return "", fmt.Errorf("failed to register identity: %w", err)
	}
	ctx.GetStub().PutState(fmt.Sprintf("FABRIC_OF_%s", clientID), []byte(fabricID))
	if role != "" {
		ctx.GetStub().PutState(fmt.Sprintf("ROLE_%s", fabricID), []byte(role))
	}

	emitEvent(ctx, "IdentityRegistered", map[string]string{"fabricID": fabricID, "role": role})
	auditLog(ctx, fabricID, "IDENTITY_REGISTERED", fmt.Sprintf("Identity '%s' registered with role '%s'", fabricID, role))
	return fabricID, nil
}

func (s *SmartContract) SubmitOTR(
	ctx contractapi.TransactionContextInterface,
	otrID, otrHash, photoHash, signatureHash, aadhaarHash,
	category, educationLevel string,
	isPWDStr, isSportsStr, isWidowStr, isExSoldierStr, isGovtEmployeeStr string,
) error {
	isPWD := isPWDStr == "true"
	isSports := isSportsStr == "true"
	isWidow := isWidowStr == "true"
	isExSoldier := isExSoldierStr == "true"
	isGovtEmployee := isGovtEmployeeStr == "true"
	if err := requireRole(ctx, ROLE_CANDIDATE); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{
		"otrID": otrID, "otrHash": otrHash, "photoHash": photoHash,
		"signatureHash": signatureHash, "aadhaarHash": aadhaarHash,
		"category": category, "educationLevel": educationLevel,
	}); err != nil {
		return err
	}
	for field, hash := range map[string]string{
		"otrHash": otrHash, "photoHash": photoHash,
		"signatureHash": signatureHash, "aadhaarHash": aadhaarHash,
	} {
		if err := validHash(hash, field); err != nil {
			return err
		}
	}
	if !validCategories[category] {
		return fmt.Errorf("invalid category '%s' — allowed: UR, OBC, SC, ST, EWS", category)
	}
	if !validEducationLevels[educationLevel] {
		return fmt.Errorf("invalid educationLevel '%s' — allowed: 10TH, 12TH, GRADUATE, PG", educationLevel)
	}

	fid, err := callerFabricID(ctx)
	if err != nil {
		return err
	}
	if b, _ := ctx.GetStub().GetState(fmt.Sprintf("OTR_%s", otrID)); b != nil {
		return fmt.Errorf("OTR '%s' already exists", otrID)
	}

	t := getTimestamp(ctx)
	otr := OTR{
		DocType:        "OTR",
		OTRID:          otrID,
		CandidateID:    fid,
		OTRHash:        otrHash,
		PhotoHash:      photoHash,
		SignatureHash:  signatureHash,
		AadhaarHash:    aadhaarHash,
		Category:       category,
		EducationLevel: educationLevel,
		IsPWD:          isPWD,
		IsSports:       isSports,
		IsWidow:        isWidow,
		IsExSoldier:    isExSoldier,
		IsGovtEmployee: isGovtEmployee,
		Status:         OTR_SUBMITTED,
		CreatedAt:      t,
		UpdatedAt:      t,
	}
	if err := putJSON(ctx, fmt.Sprintf("OTR_%s", otrID), otr); err != nil {
		return fmt.Errorf("failed to submit OTR: %w", err)
	}
	emitEvent(ctx, "OTRSubmitted", map[string]string{"otrID": otrID, "candidateID": fid})
	auditLog(ctx, otrID, "OTR_SUBMITTED", fmt.Sprintf("OTR '%s' submitted by '%s'", otrID, fid))
	return nil
}

func (s *SmartContract) UpdateOTR(
	ctx contractapi.TransactionContextInterface,
	otrID, newOTRHash, newPhotoHash, newSignatureHash, newAadhaarHash,
	category, educationLevel string,
	isPWDStr, isSportsStr, isWidowStr, isExSoldierStr, isGovtEmployeeStr string,
) error {
	isPWD := isPWDStr == "true"
	isSports := isSportsStr == "true"
	isWidow := isWidowStr == "true"
	isExSoldier := isExSoldierStr == "true"
	isGovtEmployee := isGovtEmployeeStr == "true"
	if err := requireRole(ctx, ROLE_CANDIDATE); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{
		"otrID": otrID, "newOTRHash": newOTRHash,
		"newPhotoHash": newPhotoHash, "newSignatureHash": newSignatureHash,
		"newAadhaarHash": newAadhaarHash, "category": category,
		"educationLevel": educationLevel,
	}); err != nil {
		return err
	}
	for field, hash := range map[string]string{
		"newOTRHash": newOTRHash, "newPhotoHash": newPhotoHash,
		"newSignatureHash": newSignatureHash, "newAadhaarHash": newAadhaarHash,
	} {
		if err := validHash(hash, field); err != nil {
			return err
		}
	}
	if !validCategories[category] {
		return fmt.Errorf("invalid category '%s'", category)
	}
	if !validEducationLevels[educationLevel] {
		return fmt.Errorf("invalid educationLevel '%s'", educationLevel)
	}

	fid, err := callerFabricID(ctx)
	if err != nil {
		return err
	}
	otr, err := loadOTR(ctx, otrID)
	if err != nil {
		return err
	}
	if otr.CandidateID != fid {
		return fmt.Errorf("access denied: OTR '%s' does not belong to caller", otrID)
	}
	if otr.Status == OTR_LOCKED {
		return fmt.Errorf("OTR '%s' is LOCKED — cannot update after application is submitted", otrID)
	}

	otr.OTRHash        = newOTRHash
	otr.PhotoHash      = newPhotoHash
	otr.SignatureHash  = newSignatureHash
	otr.AadhaarHash    = newAadhaarHash
	otr.Category       = category
	otr.EducationLevel = educationLevel
	otr.IsPWD          = isPWD
	otr.IsSports       = isSports
	otr.IsWidow        = isWidow
	otr.IsExSoldier    = isExSoldier
	otr.IsGovtEmployee = isGovtEmployee
	otr.UpdatedAt      = getTimestamp(ctx)

	if err := putJSON(ctx, fmt.Sprintf("OTR_%s", otrID), otr); err != nil {
		return fmt.Errorf("failed to update OTR: %w", err)
	}
	emitEvent(ctx, "OTRUpdated", map[string]string{"otrID": otrID, "candidateID": fid})
	auditLog(ctx, otrID, "OTR_UPDATED", fmt.Sprintf("OTR '%s' updated by '%s'", otrID, fid))
	return nil
}

func (s *SmartContract) SubmitApplication(
	ctx contractapi.TransactionContextInterface,
	appID, reqID, advNumber, otrID,
	appFormHash, feeHash, txnID, feeAmount,
	locationPref1, locationPref2, locationPref3,
	appliedCategory string,
) error {
	if err := requireRole(ctx, ROLE_CANDIDATE); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{
		"appID": appID, "reqID": reqID, "advNumber": advNumber, "otrID": otrID,
		"appFormHash": appFormHash, "feeHash": feeHash, "txnID": txnID,
		"feeAmount": feeAmount, "locationPref1": locationPref1,
		"locationPref2": locationPref2, "locationPref3": locationPref3,
		"appliedCategory": appliedCategory,
	}); err != nil {
		return err
	}
	if err := validHash(appFormHash, "appFormHash"); err != nil {
		return err
	}
	if err := validHash(feeHash, "feeHash"); err != nil {
		return err
	}
	if !validCategories[appliedCategory] {
		return fmt.Errorf("invalid appliedCategory '%s'", appliedCategory)
	}

	fid, err := callerFabricID(ctx)
	if err != nil {
		return err
	}
	if b, _ := ctx.GetStub().GetState(fmt.Sprintf("APP_%s", appID)); b != nil {
		return fmt.Errorf("application '%s' already exists", appID)
	}

	otr, err := loadOTR(ctx, otrID)
	if err != nil {
		return err
	}
	if otr.CandidateID != fid {
		return fmt.Errorf("access denied: OTR '%s' does not belong to caller", otrID)
	}
	if otr.Status == OTR_LOCKED {
		return fmt.Errorf("OTR '%s' is already LOCKED by another application", otrID)
	}
	if otr.Status != OTR_SUBMITTED {
		return fmt.Errorf("OTR '%s' must be SUBMITTED before applying (current: %s)", otrID, otr.Status)
	}
	if appliedCategory != CAT_UR && appliedCategory != otr.Category {
		return fmt.Errorf("category mismatch: OTR is '%s' but applying as '%s'", otr.Category, appliedCategory)
	}

	t := getTimestamp(ctx)
	otr.Status    = OTR_LOCKED
	otr.UpdatedAt = t
	if err := putJSON(ctx, fmt.Sprintf("OTR_%s", otrID), otr); err != nil {
		return fmt.Errorf("failed to lock OTR: %w", err)
	}

	app := Application{
		DocType:              "APPLICATION",
		AppID:                appID,
		RequisitionID:        reqID,
		AdvNumber:            advNumber,
		OTRID:                otrID,
		CandidateID:          fid,
		AppFormHash:          appFormHash,
		FeeHash:              feeHash,
		TxnID:                txnID,
		FeeAmount:            feeAmount,
		LocationPref1:        locationPref1,
		LocationPref2:        locationPref2,
		LocationPref3:        locationPref3,
		AppliedCategory:      appliedCategory,
		EligibilityConfirmed: true,
		Status:               APP_SUBMITTED,
		CreatedAt:            t,
		UpdatedAt:            t,
	}
	if err := putJSON(ctx, fmt.Sprintf("APP_%s", appID), app); err != nil {
		return fmt.Errorf("failed to submit application: %w", err)
	}
	emitEvent(ctx, "ApplicationSubmitted", map[string]string{
		"appID": appID, "candidateID": fid, "reqID": reqID, "txnID": txnID,
	})
	auditLog(ctx, appID, "APPLICATION_SUBMITTED",
		fmt.Sprintf("Application '%s' by '%s' for '%s' (txn: %s)", appID, fid, reqID, txnID))
	return nil
}

func (s *SmartContract) UploadDocument(
	ctx contractapi.TransactionContextInterface,
	docID, appID, docCategory, docHash string,
) error {
	if err := requireRole(ctx, ROLE_CANDIDATE); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{
		"docID": docID, "appID": appID, "docCategory": docCategory, "docHash": docHash,
	}); err != nil {
		return err
	}
	if err := validHash(docHash, "docHash"); err != nil {
		return err
	}
	if !validDocCategories[docCategory] {
		return fmt.Errorf("invalid docCategory '%s'", docCategory)
	}

	fid, err := callerFabricID(ctx)
	if err != nil {
		return err
	}
	app, err := loadApplication(ctx, appID)
	if err != nil {
		return err
	}
	if app.CandidateID != fid {
		return fmt.Errorf("access denied: application '%s' does not belong to caller", appID)
	}
	if app.Status == APP_REJECTED {
		return fmt.Errorf("cannot upload documents for a REJECTED application")
	}

	otr, err := loadOTR(ctx, app.OTRID)
	if err != nil {
		return err
	}
	if docCategory == DOC_PWD && !otr.IsPWD {
		return fmt.Errorf("cannot upload PWD certificate: OTR isPWD flag is not set")
	}
	if docCategory == DOC_WIDOW && !otr.IsWidow {
		return fmt.Errorf("cannot upload Widow certificate: OTR isWidow flag is not set")
	}
	if docCategory == DOC_SPORTS && !otr.IsSports {
		return fmt.Errorf("cannot upload Sports certificate: OTR isSports flag is not set")
	}
	if docCategory == DOC_EX_SERVICEMEN && !otr.IsExSoldier {
		return fmt.Errorf("cannot upload Ex-Servicemen certificate: OTR isExSoldier flag is not set")
	}

	if b, _ := ctx.GetStub().GetState(fmt.Sprintf("DOC_%s", docID)); b != nil {
		return fmt.Errorf("document '%s' already exists", docID)
	}

	t := getTimestamp(ctx)
	doc := Document{
		DocType:     "DOCUMENT",
		DocID:       docID,
		AppID:       appID,
		CandidateID: fid,
		DocCategory: docCategory,
		DocHash:     docHash,
		Status:      DOC_PENDING,
		CreatedAt:   t,
		UpdatedAt:   t,
	}
	if err := putJSON(ctx, fmt.Sprintf("DOC_%s", docID), doc); err != nil {
		return fmt.Errorf("failed to upload document: %w", err)
	}
	emitEvent(ctx, "DocumentUploaded", map[string]string{
		"docID": docID, "appID": appID, "docCategory": docCategory,
	})
	auditLog(ctx, docID, "DOCUMENT_UPLOADED",
		fmt.Sprintf("Document '%s' (%s) uploaded for app '%s'", docID, docCategory, appID))
	return nil
}

func (s *SmartContract) VerifyDocument(
	ctx contractapi.TransactionContextInterface,
	docID, status, remarks string,
) error {
	if err := requireRole(ctx, ROLE_ADMIN); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"docID": docID, "status": status}); err != nil {
		return err
	}
	if !validDocStatuses[status] {
		return fmt.Errorf("invalid status '%s' — allowed: VERIFIED, REJECTED", status)
	}
	if status == DOC_REJECTED && strings.TrimSpace(remarks) == "" {
		return fmt.Errorf("'remarks' required when rejecting a document")
	}

	adminFID, err := callerFabricID(ctx)
	if err != nil {
		return err
	}
	doc, err := loadDocument(ctx, docID)
	if err != nil {
		return err
	}
	if doc.Status != DOC_PENDING {
		return fmt.Errorf("document '%s' is already %s", docID, doc.Status)
	}

	t := getTimestamp(ctx)
	doc.Status     = status
	doc.Remarks    = remarks
	doc.VerifiedBy = adminFID
	doc.VerifiedAt = t
	doc.UpdatedAt  = t

	if err := putJSON(ctx, fmt.Sprintf("DOC_%s", docID), doc); err != nil {
		return fmt.Errorf("failed to verify document: %w", err)
	}
	emitEvent(ctx, "DocumentVerified", map[string]string{"docID": docID, "status": status})
	auditLog(ctx, docID, "DOCUMENT_VERIFIED",
		fmt.Sprintf("Document '%s' → '%s' by admin '%s'", docID, status, adminFID))
	return nil
}

func (s *SmartContract) UpdateApplicationStatus(
	ctx contractapi.TransactionContextInterface,
	appID, newStatus, reason string,
) error {
	if err := requireRole(ctx, ROLE_ADMIN); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{"appID": appID, "newStatus": newStatus}); err != nil {
		return err
	}
	allowed := map[string]bool{
		APP_UNDER_REVIEW: true, APP_ACCEPTED: true, APP_REJECTED: true,
	}
	if !allowed[newStatus] {
		return fmt.Errorf("invalid newStatus '%s' — allowed: UNDER_REVIEW, ACCEPTED, REJECTED", newStatus)
	}
	if newStatus == APP_REJECTED && strings.TrimSpace(reason) == "" {
		return fmt.Errorf("'reason' required when rejecting an application")
	}

	adminFID, err := callerFabricID(ctx)
	if err != nil {
		return err
	}
	app, err := loadApplication(ctx, appID)
	if err != nil {
		return err
	}
	if app.Status == APP_ACCEPTED || app.Status == APP_REJECTED {
		return fmt.Errorf("application '%s' is already in final status '%s'", appID, app.Status)
	}

	t := getTimestamp(ctx)
	app.Status     = newStatus
	app.ReviewedBy = adminFID
	app.ReviewedAt = t
	app.UpdatedAt  = t
	if newStatus == APP_REJECTED {
		app.RejectionReason = reason
	}

	if err := putJSON(ctx, fmt.Sprintf("APP_%s", appID), app); err != nil {
		return fmt.Errorf("failed to update application status: %w", err)
	}
	emitEvent(ctx, "ApplicationStatusUpdated", map[string]string{
		"appID": appID, "newStatus": newStatus, "reviewedBy": adminFID,
	})
	auditLog(ctx, appID, "APPLICATION_STATUS_UPDATED",
		fmt.Sprintf("Application '%s' → '%s' by admin '%s'", appID, newStatus, adminFID))
	return nil
}

func (s *SmartContract) IssueAdmitCard(
	ctx contractapi.TransactionContextInterface,
	hallTicketNo, appID, postName, seatNumber, centreCode,
	examDate, reportingTime, examTime,
	durationMinsStr,
	venueName, venueAddress, admitCardHash string,
) error {
	durationMins, _ := strconv.Atoi(durationMinsStr)
	if err := requireRole(ctx, ROLE_ADMIN); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{
		"hallTicketNo": hallTicketNo, "appID": appID, "postName": postName,
		"seatNumber": seatNumber, "centreCode": centreCode,
		"examDate": examDate, "reportingTime": reportingTime, "examTime": examTime,
		"venueName": venueName, "venueAddress": venueAddress, "admitCardHash": admitCardHash,
	}); err != nil {
		return err
	}
	if err := validHash(admitCardHash, "admitCardHash"); err != nil {
		return err
	}
	if durationMins <= 0 {
		return fmt.Errorf("durationMins must be greater than zero")
	}
	adminFID, err := callerFabricID(ctx)
	if err != nil {
		return err
	}
	app, err := loadApplication(ctx, appID)
	if err != nil {
		return err
	}
	if app.Status != APP_ACCEPTED {
		return fmt.Errorf("admit card can only be issued for ACCEPTED applications — current status: '%s'", app.Status)
	}
	if existing, _ := ctx.GetStub().GetState(fmt.Sprintf("ADMITCARD_BY_APP_%s", appID)); existing != nil {
		return fmt.Errorf("admit card already issued for application '%s'", appID)
	}
	if b, _ := ctx.GetStub().GetState(fmt.Sprintf("ADMITCARD_%s", hallTicketNo)); b != nil {
		return fmt.Errorf("admit card '%s' already issued", hallTicketNo)
	}
	t := getTimestamp(ctx)
	ac := AdmitCard{
		DocType:       "ADMITCARD",
		HallTicketNo:  hallTicketNo,
		AppID:         appID,
		OTRID:         app.OTRID,
		CandidateID:   app.CandidateID,
		AdvNumber:     app.AdvNumber,
		PostName:      postName,
		SeatNumber:    seatNumber,
		CentreCode:    centreCode,
		ExamDate:      examDate,
		ReportingTime: reportingTime,
		ExamTime:      examTime,
		DurationMins:  durationMins,
		VenueName:     venueName,
		VenueAddress:  venueAddress,
		AdmitCardHash: admitCardHash,
		Status:        ADMITCARD_ISSUED,
		IssuedBy:      adminFID,
		IssuedAt:      t,
	}
	if err := putJSON(ctx, fmt.Sprintf("ADMITCARD_%s", hallTicketNo), ac); err != nil {
		return fmt.Errorf("failed to issue admit card: %w", err)
	}
	ctx.GetStub().PutState(fmt.Sprintf("ADMITCARD_BY_APP_%s", appID), []byte(hallTicketNo))
	emitEvent(ctx, "AdmitCardIssued", map[string]string{
		"hallTicketNo": hallTicketNo, "appID": appID,
		"candidateID": app.CandidateID, "issuedBy": adminFID,
	})
	auditLog(ctx, hallTicketNo, "ADMITCARD_ISSUED",
		fmt.Sprintf("Admit card '%s' issued for app '%s' by admin '%s'", hallTicketNo, appID, adminFID))
	return nil
}

func (s *SmartContract) BulkIssueAdmitCard(
	ctx contractapi.TransactionContextInterface,
	batchID, reqID, deptID, totalCountStr, batchHash string,
) error {
	if err := requireRole(ctx, ROLE_ADMIN); err != nil {
		return err
	}
	if err := nonEmpty(map[string]string{
		"batchID":   batchID,
		"reqID":     reqID,
		"deptID":    deptID,
		"batchHash": batchHash,
	}); err != nil {
		return err
	}
	if err := validHash(batchHash, "batchHash"); err != nil {
		return err
	}

	totalCount, err := strconv.Atoi(totalCountStr)
	if err != nil || totalCount <= 0 {
		return fmt.Errorf("totalCount must be a valid positive integer")
	}

	adminFID, err := callerFabricID(ctx)
	if err != nil {
		return err
	}

	key := fmt.Sprintf("ADMITCARD_BATCH_%s", batchID)
	if b, _ := ctx.GetStub().GetState(key); b != nil {
		return fmt.Errorf("batch '%s' already exists", batchID)
	}

	t := getTimestamp(ctx)
	batch := AdmitCardBatch{
		DocType:    "ADMITCARD_BATCH",
		BatchID:    batchID,
		ReqID:      reqID,
		DeptID:     deptID,
		TotalCount: totalCount,
		BatchHash:  batchHash,
		IssuedBy:   adminFID,
		IssuedAt:   t,
	}
	if err := putJSON(ctx, key, batch); err != nil {
		return fmt.Errorf("failed to store admit card batch: %w", err)
	}

	emitEvent(ctx, "AdmitCardBatchIssued", map[string]string{
		"batchID":    batchID,
		"reqID":      reqID,
		"deptID":     deptID,
		"totalCount": totalCountStr,
		"issuedBy":   adminFID,
	})
	auditLog(ctx, batchID, "ADMITCARD_BATCH_ISSUED",
		fmt.Sprintf("Batch '%s' — %s admit cards for req '%s' dept '%s' by admin '%s'",
			batchID, totalCountStr, reqID, deptID, adminFID))
	return nil
}

 func (s *SmartContract) GetAdmitCardBatch(
	ctx contractapi.TransactionContextInterface,
	batchID string,
) (*AdmitCardBatch, error) {
	if err := nonEmpty(map[string]string{"batchID": batchID}); err != nil {
		return nil, err
	}
	b, err := ctx.GetStub().GetState(fmt.Sprintf("ADMITCARD_BATCH_%s", batchID))
	if err != nil || b == nil {
		return nil, fmt.Errorf("batch not found: %s", batchID)
	}
	var batch AdmitCardBatch
	if err := json.Unmarshal(b, &batch); err != nil {
		return nil, fmt.Errorf("failed to deserialize batch: %w", err)
	}
	return &batch, nil
}

func (s *SmartContract) VerifyBatchHash(
	ctx contractapi.TransactionContextInterface,
	batchID, hash string,
) (bool, error) {
	if err := nonEmpty(map[string]string{"batchID": batchID, "hash": hash}); err != nil {
		return false, err
	}
	batch, err := s.GetAdmitCardBatch(ctx, batchID)
	if err != nil {
		return false, err
	}
	return batch.BatchHash == hash, nil
}

func (s *SmartContract) GetOTR(ctx contractapi.TransactionContextInterface, otrID string) (*OTR, error) {
	if err := nonEmpty(map[string]string{"otrID": otrID}); err != nil {
		return nil, err
	}
	return loadOTR(ctx, otrID)
}

func (s *SmartContract) GetApplication(ctx contractapi.TransactionContextInterface, appID string) (*Application, error) {
	if err := nonEmpty(map[string]string{"appID": appID}); err != nil {
		return nil, err
	}
	return loadApplication(ctx, appID)
}

func (s *SmartContract) GetDocument(ctx contractapi.TransactionContextInterface, docID string) (*Document, error) {
	if err := nonEmpty(map[string]string{"docID": docID}); err != nil {
		return nil, err
	}
	return loadDocument(ctx, docID)
}

func (s *SmartContract) GetAdmitCard(ctx contractapi.TransactionContextInterface, hallTicketNo string) (*AdmitCard, error) {
	if err := nonEmpty(map[string]string{"hallTicketNo": hallTicketNo}); err != nil {
		return nil, err
	}
	return loadAdmitCard(ctx, hallTicketNo)
}

func (s *SmartContract) GetAdmitCardByApp(ctx contractapi.TransactionContextInterface, appID string) (*AdmitCard, error) {
	if err := nonEmpty(map[string]string{"appID": appID}); err != nil {
		return nil, err
	}
	b, err := ctx.GetStub().GetState(fmt.Sprintf("ADMITCARD_BY_APP_%s", appID))
	if err != nil || b == nil {
		return nil, fmt.Errorf("no admit card found for application '%s'", appID)
	}
	return loadAdmitCard(ctx, string(b))
}

func (s *SmartContract) VerifyApplicationHash(
	ctx contractapi.TransactionContextInterface,
	appID, hash string,
) (bool, error) {
	if err := nonEmpty(map[string]string{"appID": appID, "hash": hash}); err != nil {
		return false, err
	}
	app, err := loadApplication(ctx, appID)
	if err != nil {
		return false, err
	}
	return app.AppFormHash == hash || app.FeeHash == hash, nil
}

func (s *SmartContract) VerifyAdmitCardHash(
	ctx contractapi.TransactionContextInterface,
	hallTicketNo, hash string,
) (bool, error) {
	if err := nonEmpty(map[string]string{"hallTicketNo": hallTicketNo, "hash": hash}); err != nil {
		return false, err
	}
	ac, err := loadAdmitCard(ctx, hallTicketNo)
	if err != nil {
		return false, err
	}
	return ac.AdmitCardHash == hash, nil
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
