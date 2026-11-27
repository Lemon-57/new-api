package middleware

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/gin-gonic/gin"
)

const contextKeyAuthorizedModelBody = "authorized_token_model_body"

type modelDeclarationCheck struct {
	allows func(string) bool
	found  bool
	denied string
}

func (check *modelDeclarationCheck) visit(modelName string) {
	if candidate := strings.TrimSpace(modelName); candidate != "" {
		check.found = true
		if check.denied == "" && !check.allows(candidate) {
			check.denied = candidate
		}
	}
}

func (check *modelDeclarationCheck) UnmarshalJSON(raw []byte) error {
	if len(raw) == 0 || raw[0] != '"' {
		return nil
	}
	var modelName string
	if err := common.Unmarshal(raw, &modelName); err != nil {
		return err
	}
	check.visit(modelName)
	return nil
}

type modelDeclarationProjection struct {
	Model modelDeclarationCheck `json:"model"`
}

func enforceTokenModelAccess(console *gin.Context, effectiveModel, originalModel string) bool {
	if accessErr := CheckTokenModelAccess(console, effectiveModel, originalModel); accessErr != nil {
		abortWithOpenAiMessage(console, accessErr.StatusCode, accessErr.Error())
		return false
	}
	return true
}

func CheckTokenModelAccess(console *gin.Context, effectiveModel, originalModel string) *types.NewAPIError {
	if !common.GetContextKeyBool(console, constant.ContextKeyTokenModelLimitEnabled) {
		return nil
	}
	limit, found := common.GetContextKeyType[map[string]bool](console, constant.ContextKeyTokenModelLimit)
	if !found {
		return types.NewErrorWithStatusCode(errors.New(i18n.T(console, i18n.MsgDistributorTokenNoModelAccess)), types.ErrorCodeAccessDenied, http.StatusForbidden, types.ErrOptionWithSkipRetry())
	}
	forbidden := func(modelName string) *types.NewAPIError {
		message := i18n.T(console, i18n.MsgDistributorTokenModelForbidden, map[string]any{"Model": modelName})
		return types.NewErrorWithStatusCode(errors.New(message), types.ErrorCodeAccessDenied, http.StatusForbidden, types.ErrOptionWithSkipRetry())
	}
	if effectiveModel == "" || !TokenModelLimitAllows(limit, effectiveModel) {
		return forbidden(effectiveModel)
	}
	switch console.Request.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		return nil
	}
	path := console.Request.URL.Path
	if strings.HasPrefix(path, "/v1beta/models/") || strings.HasPrefix(path, "/v1/models/") ||
		strings.HasPrefix(path, "/v1/tools/search") || strings.HasPrefix(path, "/v1/tools/fetch") {
		return nil
	}
	contentType := console.ContentType()
	jsonBody := strings.HasPrefix(contentType, gin.MIMEJSON) || strings.HasSuffix(contentType, "+json")
	if !jsonBody && contentType != gin.MIMEMultipartPOSTForm && contentType != gin.MIMEPOSTForm {
		return nil
	}
	storage, err := common.GetBodyStorage(console)
	var check modelDeclarationCheck
	if err == nil {
		if approved, _ := console.Get(contextKeyAuthorizedModelBody); approved == storage || storage.Size() == 0 {
			return nil
		}
		check.allows = func(candidate string) bool {
			return candidate == originalModel || TokenModelLimitAllows(limit, candidate)
		}
		if jsonBody {
			check, err = checkJSONModelDeclarations(storage, check)
		} else {
			check, err = checkFormModelDeclarations(console, storage, contentType, check)
		}
	}
	if err != nil {
		message := i18n.T(console, i18n.MsgDistributorInvalidRequest, map[string]any{"Error": err.Error()})
		return types.NewErrorWithStatusCode(errors.New(message), types.ErrorCodeInvalidRequest, invalidRequestStatus(err), types.ErrOptionWithSkipRetry())
	}
	if check.denied != "" {
		return forbidden(check.denied)
	}
	console.Set(contextKeyAuthorizedModelBody, storage)
	return nil
}

func checkJSONModelDeclarations(storage common.BodyStorage, check modelDeclarationCheck) (modelDeclarationCheck, error) {
	decode := func(target any) error {
		if !storage.IsDisk() {
			body, err := storage.Bytes()
			if err != nil {
				return err
			}
			return common.Unmarshal(body, target)
		}
		reader, err := storage.NewReader()
		if err != nil {
			return err
		}
		defer reader.Close()
		return common.DecodeJsonBody(reader, target)
	}
	root := modelDeclarationProjection{Model: check}
	if err := decode(&root); err != nil || root.Model.found {
		return root.Model, err
	}
	wrapped := struct {
		Session modelDeclarationProjection `json:"session"`
	}{Session: root}
	err := decode(&wrapped)
	var fieldError *json.UnmarshalTypeError
	if errors.As(err, &fieldError) && fieldError.Type == reflect.TypeFor[modelDeclarationProjection]() && strings.EqualFold(fieldError.Field, "session") {
		err = nil
	}
	return wrapped.Session.Model, err
}

func checkFormModelDeclarations(console *gin.Context, storage common.BodyStorage, contentType string, check modelDeclarationCheck) (modelDeclarationCheck, error) {
	var fields map[string][]string
	if contentType == gin.MIMEMultipartPOSTForm {
		form, err := common.ParseMultipartFormReusable(console)
		if err != nil {
			return check, err
		}
		defer form.RemoveAll()
		fields = form.Value
	} else {
		raw, err := storage.Bytes()
		if err != nil {
			return check, err
		}
		fields, err = url.ParseQuery(string(raw))
		if err != nil {
			return check, err
		}
	}
	for _, modelName := range fields["model"] {
		check.visit(modelName)
	}
	if !check.found {
		for _, session := range fields["session"] {
			request := modelDeclarationProjection{Model: check}
			if common.UnmarshalJsonStr(session, &request) == nil {
				check = request.Model
				if check.denied != "" {
					break
				}
			}
		}
	}
	return check, nil
}
