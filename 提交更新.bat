@echo off
chcp 936 >nul
title 提交更新到 GitHub
cd /d "%~dp0"

echo ================================================
echo   提交代码到 GitHub
echo ================================================
echo.

set "MSG="
set /p "MSG=输入本次改动说明 (回车用默认 更新代码): "
if "%MSG%"=="" set "MSG=更新代码"

echo.
echo [1/3] 暂存改动...
git add .
echo [2/3] 提交...
git commit -m "%MSG%"
if errorlevel 1 (
    echo.
    echo   没有改动需要提交, 或提交失败
    pause
    exit /b 1
)
echo [3/3] 推送到 GitHub...
git push
if errorlevel 1 (
    echo.
    echo   [错误] 推送失败, 检查网络或 token
    pause
    exit /b 1
)
echo.
echo   已上传完成
pause
